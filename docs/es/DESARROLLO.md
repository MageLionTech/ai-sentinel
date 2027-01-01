<!--
Copyright (c) 2026-present Rubén García Rodela
Licensed under the Open Software License version 3.0
SPDX-License-Identifier: OSL-3.0
-->

# Desarrollo

**Índice:**

- [Arquitectura](#arquitectura)
- [Modelo de datos](#modelo-de-datos)
- [Cómo extender el módulo](#cómo-extender-el-módulo)
- [Añadir una fuente](#añadir-una-fuente)
- [Añadir una regla](#añadir-una-regla)
- [Añadir un proveedor de IA](#añadir-un-proveedor-de-ia)
- [Añadir una plataforma de mitigación](#añadir-una-plataforma-de-mitigación)
- [Añadir un backend de bloqueo](#añadir-un-backend-de-bloqueo)
- [Añadir un verificador del bloqueo automático](#añadir-un-verificador-del-bloqueo-automático)
- [Cambiar el prompt](#cambiar-el-prompt)
- [Limitaciones conocidas](#limitaciones-conocidas)
- [Pruebas](#pruebas)
- [Principios que no hay que romper](#principios-que-no-hay-que-romper)

---

## Arquitectura

```
POST /aisentinel/webhook/receive/source/<código>
  Controller\Webhook\Receive
    Model\Webhook\ClientIpResolver       IP de la conexión o de la cabecera de confianza (nunca X-Forwarded-For)
    Model\Webhook\RequestAuthenticator   fuente activa, secreto, IPs remitentes, tamaño
    Model\Ingestion\EventIngestor        límite por minuto y fuente, guarda el cuerpo tal cual, deduplica
    → 202 + cola magelion.aisentinel.event.process
    Model\Processing\ImmediateProcessor  (tras fastcgi_finish_request) procesa en la misma petición

Model\Processing\EventProcessor          reserva el evento (atómico), una sola vez aunque haya varios caminos
  Api\InboundSourceInterface::normalize() (vía Model\Source\Pool)  → NormalizedAlertInterface
  Model\Processing\AlertRecorder         crea/actualiza alerta y sujetos, decide el Outcome
  Model\Processing\AlertFollowUp         seguimiento con reserva y versión (reintentable)
    Model\Analysis\AlertAnalyzer         nivel base + EvidenceExtractorPool + RulePool
    Model\Ai\AiAnalyzer                  PromptBuilder → ProviderPool → VerdictValidator
    Model\AutoBlock\AutoBlocker          AutoBlockPolicy (+ verificadores) → BlockManager
      Model\AutoBlock\RuleAutoBlocker    rutas y user agents → BlockManager
    Model\Notification\AlertNotifier     email en el momento o resumen

Model\Mitigation\MitigationAdvisor       tipo de mitigación por sujeto → PlaybookPool (ficha y email)
Model\Mitigation\BlockManager            bloqueo/desbloqueo (BlockSafeguards) → Backend\BlockBackendPool → backend activo
                                         (Fastly, nginx, Cloudflare o uno de un módulo de extensión)
```

Si algo falla en el seguimiento, se reintenta con el cron de rescate (`Cron\ProcessPendingEvents`). Tanto el evento
como el seguimiento tienen reserva atómica, así que el procesado inmediato, el consumidor de la cola y el cron pueden
coincidir sin procesar dos veces.

| Carpeta                              | Contenido                                                                    |
| ------------------------------------ | ---------------------------------------------------------------------------- |
| `Api/`                               | Interfaces de los puntos de extensión y DTOs normalizados                    |
| `Model/Source/`                      | Pool de fuentes y adaptadores New Relic (también la genérica), Grafana y Kibana |
| `Model/Analysis/`                    | Nivel base, evidencia, reglas y presentación de hallazgos                    |
| `Model/Ai/`, `Model/Llm/`            | Prompt, validación del veredicto, enmascarado de IPs y proveedores HTTP      |
| `Model/Mitigation/`                  | Guías por plataforma, salvaguardas, bloqueos y backends (`Backend/`)         |
| `Model/Fastly/`, `Model/Cloudflare/` | Clientes de API de los backends del borde                                    |
| `Model/Verifier/`                    | Verificadores del bloqueo automático en Loki y Elasticsearch / OpenSearch    |
| `Model/AutoBlock/`                   | Política y ejecución del bloqueo automático                                  |
| `Model/Storage/`                     | Acceso a las tablas (SQL con condiciones atómicas donde hay concurrencia)    |
| `Helper/Config.php`                  | Toda la configuración, con validación y valores seguros por defecto          |

## Modelo de datos

| Tabla                               | Contenido                                                                                                                      |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `magelion_aisentinel_event`         | Cada aviso recibido: cuerpo sin tocar, hash, IP remitente, estado de procesado y `outcome`                                     |
| `magelion_aisentinel_alert`         | Una fila por alerta (`source_code` + id externo): estado, niveles, hallazgos, contexto normalizado, seguimiento y notificación |
| `magelion_aisentinel_alert_subject` | Sujetos de cada alerta (IP, JA3, JA4, user agent) con su nivel, si fue notificado y la decisión del bloqueo automático         |
| `magelion_aisentinel_ai_analysis`   | Cada intento de análisis con IA: modelo, prompt, hash de la entrada, resultado validado, tokens y latencia                     |
| `magelion_aisentinel_mitigation`    | Bloqueos en el borde (reales y simulados): valor, tipo, caducidad, origen y entrada remota                                     |
| `magelion_aisentinel_audit`         | Acciones del admin, del CLI y automáticas                                                                                      |
| `magelion_aisentinel_allowlist`     | Allowlist: dirección o CIDR, comentario, caducidad, backend donde está publicada, entrada remota y estado de sincronización    |
| `magelion_aisentinel_path_rule`     | Reglas de ruta: nombre, tipo de coincidencia, patrón, excepción, mayúsculas, activa y orden                                    |

Los niveles son enteros (`Model\Analysis\Severity`): `0` info, `1` bajo, `2` medio, `3` alto, `4` crítico y `-1`
desactivado.

## Cómo extender el módulo

Todos los puntos de extensión son **pools configurados en `di.xml`**: se extienden desde otro módulo sin tocar este.
Lo recomendable es un módulo propio del proyecto, por ejemplo `Vendor_AiSentinelExtension`, que declare la
dependencia en `etc/module.xml`:

```xml
<module name="Vendor_AiSentinelExtension">
    <sequence>
        <module name="MageLion_AiSentinel"/>
    </sequence>
</module>
```

y añada sus elementos en su `etc/di.xml` **global** (los argumentos de tipo array se fusionan entre módulos; en un
`di.xml` de área sustituirían los del global):

| Punto de extensión                 | Interfaz                                                     | Pool y argumento                                      |
| ---------------------------------- | ------------------------------------------------------------ | ----------------------------------------------------- |
| Fuente                             | `Api\InboundSourceInterface`                                 | `Model\Source\Pool` → `sources`                       |
| Lector de evidencia                | `Api\EvidenceExtractorInterface`                             | `Model\Analysis\EvidenceExtractorPool` → `extractors` |
| Regla                              | `Api\RuleInterface`                                          | `Model\Analysis\RulePool` → `rules`                   |
| Proveedor de IA                    | `Api\LlmProviderInterface`                                   | `Model\Llm\ProviderPool` → `providers`                |
| Plataforma de mitigación           | `Api\MitigationPlaybookInterface`                            | `Model\Mitigation\PlaybookPool` → `playbooks`         |
| Verificador del bloqueo automático | `Api\AutoBlockVerifierInterface` (`supports()` + `verify()`) | `Model\AutoBlock\AutoBlockPolicy` → `verifiers`       |
| Backend de bloqueo                 | `Api\BlockBackendInterface`                                  | `Model\Mitigation\Backend\BlockBackendPool` → `backends` |
| Comprobación del doctor            | `Api\EnvironmentCheckInterface`                              | `Model\Doctor\CheckPool` → `checks`                     |

En todos, **el nombre del `item` es el código** del elemento: es el que se guarda en base de datos y se usa en la
configuración. Tras añadir o cambiar elementos: `bin/magento setup:upgrade` (si el módulo es nuevo) y
`bin/magento cache:flush`. Si se cambia el constructor de una clase del módulo, borrar también su código generado
(`generated/code/MageLion/AiSentinel`).

## Añadir una fuente

Una fuente convierte el cuerpo de un webhook en una alerta normalizada. Si la herramienta permite personalizar el
cuerpo, no hace falta código: basta la fuente genérica (ver [INSTALACION.md](INSTALACION.md#fuente-genérica-grafana-elastic-datadog)).
Hace falta una fuente nueva cuando el formato es fijo (p. ej. el webhook nativo de una herramienta).

1. **Clase** que implemente `Api\InboundSourceInterface`:
    ```php
    class ExampleSource implements InboundSourceInterface
    {
        public function getCode(): string { return 'example'; }
        public function getLabel(): string { return 'Example Monitoring'; }

        public function normalize(array $payload): NormalizedAlertInterface
        {
            // The payload is untrusted: validate every value and keep only well-formed ones.
            $issueId = (string)($payload['alert']['id'] ?? '');
            if (!preg_match('/^[A-Za-z0-9._:-]{1,128}$/', $issueId)) {
                throw new InvalidPayloadException(__('The payload has no valid alert id.'));
            }
            // ...state (mandatory: never guess open/closed), priority, subjects, dates, context
            return new NormalizedAlert('example', $issueId, $state, $title, $condition, ...);
        }
    }
    ```
    - Lanzar `Exception\InvalidPayloadException` si no se puede normalizar: el evento queda como `rejected`.
    - **Un estado desconocido se rechaza**, no se interpreta: tratar un cierre como apertura dispararía acciones.
    - Los sujetos son `Model\Data\Subject` con los tipos de `Api\Data\SubjectInterface`, con el valor canónico (IP
      validada con `filter_var`, huellas en minúsculas, user agent recortado).
    - En `getContext()` va lo que después leerá el lector de evidencia (y verá la IA): solo datos útiles y ya
      acotados en tamaño.
    - Si el formato es el del esquema documentado con otros nombres de campo, se puede reutilizar
      `Model\Source\NewRelic\Source` como `virtualType` con otros `code` y `label`, como hace la fuente genérica.
2. **Registro** en `di.xml`:
    ```xml
    <type name="MageLion\AiSentinel\Model\Source\Pool">
        <arguments>
            <argument name="sources" xsi:type="array">
                <item name="example" xsi:type="object">Vendor\AiSentinelExtension\Model\Source\ExampleSource</item>
            </argument>
        </arguments>
    </type>
    ```
3. **Configuración**: un grupo `source_<código>` en la sección `magelion_aisentinel` del `system.xml` del módulo
   extensión, con los mismos campos que `source_generic` (`enabled`, `auth_header`, `auth_secret` con
   `Magento\Config\Model\Config\Backend\Encrypted`, `allowed_ips` con `MageLion\AiSentinel\Model\Config\Backend\CidrList`,
   `max_payload_kb`) y sus valores por defecto en `config.xml`. `Helper\Config` lee cualquier fuente por esa ruta, y
   el webhook queda disponible en `/aisentinel/webhook/receive/source/<código>`.
4. **Evidencia** (opcional pero recomendable): sin lector, la alerta tiene nivel base pero ninguna regla encuentra
   nada. Implementar `Api\EvidenceExtractorInterface`, que convierte el contexto guardado en `Model\Analysis\Evidence`:
    - `requests`: filas `{ip|null, url, status|null, count}`;
    - `profiles`: filas `{ip, requests, pct_404, pct_origin, user_agent}`, con `null` cuando se desconoce el valor.

    `ip = null` indica evidencia no atribuida a una IP, que por eso tiene un techo de nivel. Registrarlo en
    `EvidenceExtractorPool` → `extractors` con el código de la fuente. Tiene que tolerar cualquier forma de datos:
    el contexto sale de un payload no confiable.

5. **Fixtures y prueba**: dejar ejemplos anonimizados (IPs de documentación) y reproducirlos con
   `magelion:aisentinel:replay --sync --source=example <fichero>`.

## Añadir una regla

Una regla lee la `Evidence` y devuelve `Model\Analysis\Finding`. Solo sube niveles: nunca bloquea por sí sola.

**Regla de patrones de URL** (lo más habitual): no necesita clase, basta un `virtualType` de
`Model\Analysis\Rule\UrlPatternRule`:

```xml
<virtualType name="Vendor\AiSentinelExtension\Model\Rule\AdminProbeRule"
             type="MageLion\AiSentinel\Model\Analysis\Rule\UrlPatternRule">
    <arguments>
        <argument name="code" xsi:type="string">admin_probe</argument>
        <argument name="label" xsi:type="string">Probing for admin panels</argument>
    </arguments>
</virtualType>
<type name="MageLion\AiSentinel\Model\Analysis\RulePool">
    <arguments>
        <argument name="rules" xsi:type="array">
            <item name="admin_probe" xsi:type="object">Vendor\AiSentinelExtension\Model\Rule\AdminProbeRule</item>
        </argument>
    </arguments>
</type>
```

con sus campos en el grupo `analysis` del `system.xml`, siguiendo el patrón de las existentes:

- `rule_<código>_level`, con source model `MageLion\AiSentinel\Model\Config\Source\RuleLevel` (`-1` la desactiva);
- `rule_<código>_patterns`, con backend model `MageLion\AiSentinel\Model\Config\Backend\PatternList`, que valida las
  expresiones al guardar.

Poner los valores por defecto en `config.xml` (`magelion_aisentinel/analysis/rule_<código>_level` y `_patterns`).

**Regla con lógica propia**: implementar `Api\RuleInterface`, leer el nivel con `Helper\Config::getRuleLevel()`
(devolver `[]` si es `Severity::DISABLED`) y crear un `Finding` por IP (o `ip = null` si la evidencia no es de
ninguna). Los ejemplos (`examples`) son valores recibidos, no confiables: acotar número y longitud, como hace
`UrlPatternRule`. Ver `ErrorRatioRule` y `UserAgentRule`.

Si la regla es **evidencia dura** y sus rutas deben poder bloquearse automáticamente, añadir su código a la constante
`PATH_RULES` de `Model\AutoBlock\RuleAutoBlocker` y de `Model\Mitigation\MitigationAdvisor` (que decide proponer un
bloqueo sin IA).

Tras cambiar reglas, recalcular lo guardado con `bin/magento magelion:aisentinel:analyze --all`.

## Añadir un proveedor de IA

El módulo no depende de ningún otro módulo de IA: cada proveedor es una clase HTTP propia. Los proveedores
registrados aparecen solos en el selector _Proveedor_ de la configuración.

Si la API es compatible con OpenAI (Chat Completions), no hace falta código: basta con configurar su URL base con el
proveedor _OpenAI-compatible_. Si no lo es, extender `Model\Llm\Http\AbstractHttpProvider`, que ya resuelve la llamada
con Guzzle, el tiempo máximo, la ausencia de redirecciones, los errores y el log:

```php
class ExampleProvider extends AbstractHttpProvider
{
    public function getCode(): string { return 'example'; }

    protected function resolveBaseUrl(?string $configured): string
    {
        return rtrim($configured ?: 'https://api.example.com/', '/') . '/';
    }

    protected function getEndpointPath(): string { return 'v1/generate'; }

    protected function buildHeaders(LlmRequest $request): array
    {
        return ['Authorization' => 'Bearer ' . $request->getApiKey(), 'Content-Type' => 'application/json'];
    }

    protected function buildPayload(LlmRequest $request): array
    {
        // System prompt, untrusted user content and the JSON schema ($request->getSchema()),
        // using the vendor's structured output feature when it has one.
    }

    protected function parseResponse(array $body): LlmResponse
    {
        // Decoded JSON object + raw text + token usage; throw LlmException when there is no content.
    }
}
```

y registrarlo:

```xml
<type name="MageLion\AiSentinel\Model\Llm\ProviderPool">
    <arguments>
        <argument name="providers" xsi:type="array">
            <item name="example" xsi:type="object">Vendor\AiSentinelExtension\Model\Llm\ExampleProvider</item>
        </argument>
    </arguments>
</type>
```

Aunque el proveedor garantice la salida estructurada, **la respuesta siempre pasa por `Model\Ai\VerdictValidator`**:
el proveedor solo transporta. Para mostrar un nombre legible en el selector, añadirlo a
`Model\Config\Source\LlmProvider` (si no, aparece el código).

## Añadir una plataforma de mitigación

Una guía explica cómo aplicar cada tipo de mitigación en una plataforma; no ejecuta nada. Extender
`Model\Mitigation\Playbook\AbstractPlaybook` e implementar `blockIp()`, `blockUserAgent()`, `blockPath()` y
`rateLimit()`. Cada método devuelve `prerequisites`, `steps` (`{title, text, code|null}`), `undo` y `notes`. Si la
plataforma no tiene una forma razonable de aplicar ese tipo, `steps` va vacío y `notes` explica qué hacer.

- Los valores salen del `Model\Mitigation\Target` (IP o CIDR validados, patrón de user agent o de rutas). **Nunca se
  inserta texto de la IA ni del payload sin validar**: si `getUserAgentPattern()` o `getPathPattern()` devuelven
  `null`, usar `UA_PLACEHOLDER` / `PATH_PLACEHOLDER`, y la nota común explica por qué.
- Los nombres de recursos configurables (ACL, fichero, IP set...) van en campos del grupo `mitigation`.

Registrarla en `Model\Mitigation\PlaybookPool` → `playbooks`: aparece sola en _Plataforma de borde_.

## Añadir un backend de bloqueo

Un backend ejecuta los bloqueos (en un clic, CLI y automáticos) donde el proyecto los aplica: un borde (Fastly,
Cloudflare, Akamai, AWS WAF...) o un servidor web (nginx, Apache...). **Solo lee y escribe su lista**: las
salvaguardas, la allowlist del módulo, los pedidos recientes, la duración, el registro en
`magelion_aisentinel_mitigation`, la auditoría, la caducidad y la conciliación las hace `BlockManager`, igual para
todos. Implementar `Api\BlockBackendInterface`:

| Método                                          | Qué hace                                                                                                         |
| ----------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `getCode()` / `getLabel()`                      | Código (el del `item`, el que se guarda en la configuración) y nombre legible para los mensajes                  |
| `isConfigured()`                                | Si tiene credenciales / ajustes, sin llamadas remotas                                                            |
| `getIpTarget()` / `getRuleTarget()`             | Valor de `target` guardado en cada bloqueo (p. ej. `akamai_netlist`); `getRuleTarget()` `null` si no hay reglas  |
| `check(bool $useCache)` / `getCachedCheck()`    | Comprueba, solo leyendo, que un bloqueo escrito ahora bloquearía de verdad (credenciales, lista, **que algo la lee**). Ver `CheckResult` y `CheckCache` |
| `assertAddressAllowed()`                        | Protección propia del backend (p. ej. su allowlist); lanza `LocalizedException` para rechazar                     |
| `getContainer($scope, $check)`                  | Nombre e id de la lista donde van las IPs o las reglas                                                           |
| `addAddress()` / `addRule()`                    | Añade la entrada **con la marca** que recibe (`aisentinel:<id> ...`) y devuelve su id                             |
| `remove($target, $containerId, $entryId)`       | Quita una entrada; `false` si ya no estaba                                                                       |
| `listEntries()`                                 | Todas las entradas de sus listas (`{id, mark}`), para la conciliación                                             |

Registrarlo desde el módulo del proyecto:

```xml
<type name="MageLion\AiSentinel\Model\Mitigation\Backend\BlockBackendPool">
    <arguments>
        <argument name="backends" xsi:type="array">
            <item name="akamai" xsi:type="object">Vendor\AiSentinelExtension\Model\AkamaiBackend</item>
        </argument>
    </arguments>
</type>
```

Aparece solo en _Bloqueo en un clic → Backend de bloqueo_ y en `block:check --backend=akamai`. Reglas a respetar:

- **Solo toca lo suyo**: modificar o borrar únicamente entradas con la marca `aisentinel:`.
- **Errores** como `Exception\BlockBackendException` (el mensaje se muestra al usuario: sin secretos).
- **`check()` debe fallar si nada aplica la lista** (como el VCL en Fastly, la regla WAF en Cloudflare o el
  `.applied` en nginx): un bloqueo que no bloquea es peor que ninguno, porque da falsa seguridad.
- Un `target` por tipo de lista y **distinto del de otros backends**: `BlockManager` lo usa para quitar cada bloqueo
  del backend donde se aplicó aunque después se cambie de backend.
- Credenciales cifradas (`Magento\Config\Model\Config\Backend\Encrypted`) y URL de la API configurable (dobles de
  prueba).

`Model\Mitigation\Backend\NginxBackend` (fichero local), `CloudflareBackend` (API con operaciones asíncronas) y
`FastlyBackend` (IPs y reglas) son los ejemplos.

`magelion:aisentinel:doctor` informa del nuevo backend sin código adicional (reutiliza `check()`). Para cualquier
otra cosa que necesite el entorno (una cabecera de la CDN, un sidecar, un servicio externo), un módulo puede añadir
su propia sección al informe: una clase que implemente `Api\EnvironmentCheckInterface` (`run(bool $network)`
devuelve líneas `Model\Doctor\CheckResult` con estado `ok`, `info`, `warn`, `fail` o `unsupported`; solo lectura y
sin llamadas de red cuando `$network` es false) registrada en el argumento `checks` de `Model\Doctor\CheckPool`.

### Opcional: allowlist y reglas de ruta

Un backend puede implementar además dos interfaces opcionales; sin ellas el módulo sigue respetando su propia
allowlist y el admin indica que el backend no soporta reglas de ruta:

- **`Api\AllowlistBackendInterface`**: `checkAllowlist()` (si la lista está lista y su id), `addAllowlistEntry($containerId, $cidr,
  $mark)`, `removeAllowlistEntry($containerId, $entryId)` y `listAllowlistEntries($containerId)`. La marca es
  `aisentinel-allow:<id> ...`; `Model\Allowlist\AllowlistManager` (y su cron) solo tocan entradas con esa marca,
  así que las añadidas a mano se conservan.
- **`Api\PathRuleBackendInterface`**: `checkPathRules()` (listo, y el `published_hash` leído del backend, `null`
  si no hay nada publicado), `validatePathRule()` (rechazar lo que el backend no puede expresar, p. ej. lookarounds
  en Cloudflare) y `publishPathRules(array $rules, bool $exemptAllowlist, string $hash)` (sustituye el conjunto
  **entero**, idempotente; un conjunto vacío lo limpia, que es lo que pasa al cambiar de backend). Desde la 1.2.0
  cada regla lleva `allowlist_exempt` (1: la allowlist no pasa por ella, 0: todos), así que un conjunto puede
  mezclar ambas: leer `$rule['allowlist_exempt'] ?? $exemptAllowlist` (el argumento solo es el valor por defecto,
  el publicador pasa `true`).
  `Model\PathRule\PathRuleValidator` ya rechaza las expresiones no válidas y las reglas que bloquearían rutas
  vitales de la tienda antes de que lleguen al backend.

Los tres backends incluidos son los ejemplos (ACL + snippet VCL dinámico; ficheros `geo` + `map`; lista de IPs +
regla WAF personalizada).

## Añadir un verificador del bloqueo automático

Un verificador confirma, por un canal independiente del webhook, que el tráfico de una IP existe de verdad antes de
bloquearla automáticamente (p. ej. preguntando a la herramienta de monitorización). **Sin un verificador que
soporte la alerta no hay bloqueo automático**: toda la evidencia del webhook la escribe quien conoce su secreto.
Por eso una fuente nueva no se bloquea automáticamente hasta que tenga su verificador. Implementar
`Api\AutoBlockVerifierInterface`:

```php
public function supports(array $alert): bool
{
    // Only its own source's alerts, and only when it is configured.
    return $alert['source_code'] === 'example' && $this->config->isExampleVerificationEnabled();
}

public function verify(array $alert, array $subject): ?string
{
    try {
        $requests = $this->client->countRequestsFrom($subject['value']); // Re-validate the IP first.
    } catch (Throwable $exception) {
        return (string)__('Could not verify the traffic: %1', $exception->getMessage()); // Fail closed.
    }
    return $requests >= $this->config->getExampleMinRequests()
        ? null
        : (string)__('The monitoring tool only confirms %1 request(s): the alert may be forged.', $requests);
}
```

y registrarlo en `Model\AutoBlock\AutoBlockPolicy` → `verifiers`. `verify()` devuelve `null` para permitir o el
motivo del rechazo, y **tiene que fallar cerrado**: si no puede responder, rechaza, y el bloqueo queda para una
persona. Nunca meter en la consulta el valor del sujeto sin volver a validarlo (IP canónica entre comillas).
`Model\Source\NewRelic\NerdGraphVerifier` es el ejemplo.

Para un backend de logs, extender `Model\Verifier\AbstractLogVerifier`: ya resuelve `supports()` (activado y fuente
elegida), la validación de la IP, el mínimo de peticiones, los mensajes, el log de fallos y el cliente HTTP
(timeouts, sin redirecciones, errores → excepción). Solo hay que implementar `getBackendName()`,
`getConfigurationError()` y `countRequests(string $ip)`, con una clase de configuración que extienda
`Model\Verifier\AbstractVerifierConfig` (grupo propio, `sources`, `url`, `auth_type`, `min_requests`...).
`Model\Verifier\Loki\LokiVerifier` y `Model\Verifier\Elasticsearch\ElasticsearchVerifier` son los ejemplos.

## Cambiar el prompt

El prompt está en `Model\Ai\PromptBuilder` y el esquema del veredicto en el mismo sitio y en `VerdictValidator`.

- **Subir `PromptBuilder::PROMPT_VERSION`** con cualquier cambio: forma parte del hash de la entrada, de modo que los
  datos ya analizados se vuelven a analizar y cada análisis guarda con qué versión se hizo.
- Instrucciones y datos van siempre separados, y los datos se marcan como no confiables. Los sujetos van como
  referencias (`s1`, `s2`...): la IA no ve ni puede escribir IPs, y el código traduce las referencias.
- Si se añade un campo al veredicto, validarlo en `VerdictValidator` con un valor seguro por defecto.
- Antes de tocar el prompt, conviene probar si basta el _contexto de negocio_ de la configuración.
- Para ver el prompt exacto sin llamar al proveedor: `bin/magento magelion:aisentinel:ai-analyze <id> --show-prompt`.

## Limitaciones conocidas

- **El bloqueo en un clic y el automático existen para Fastly, nginx y Cloudflare**; las demás plataformas tienen
  guía de mitigación y pueden añadir su backend desde un módulo de extensión. Solo Fastly bloquea reglas (user agent,
  bot, huella, ruta); nginx y Cloudflare, solo IPs.
- **nginx no bloquea lo que sirve una caché delante** (Varnish, CDN): esas respuestas nunca llegan a nginx.
- La configuración es solo global.
- Las reglas son deterministas y solo suben niveles. La IA solo decide el tipo de mitigación y el bloqueo automático,
  nunca el nivel ni los emails.

## Pruebas

**Reproducir alertas** (sin HTTP ni cola; vale también con el módulo desactivado):

```bash
bin/magento magelion:aisentinel:replay --sync Test/Fixture/newrelic/*.json
bin/magento magelion:aisentinel:analyze <id>
bin/magento magelion:aisentinel:ai-analyze <id> --show-prompt
```

**Dobles de prueba**: todos los servicios externos tienen una URL configurable, así que se pueden sustituir por un
servidor local que imite su respuesta (p. ej. un script PHP con `php -S` dentro del contenedor):

| Servicio        | Dónde se cambia la URL                               |
| --------------- | ---------------------------------------------------- |
| Fastly          | _Bloqueo en Fastly → URL de la API_                  |
| Cloudflare      | _Bloqueo en Cloudflare → URL de la API_              |
| Loki            | _Verificación en Loki → URL_                         |
| Elasticsearch   | _Verificación en Elasticsearch → URL_                |
| NerdGraph       | _Verificación en New Relic → NerdGraph URL Override_ |
| Proveedor de IA | _Análisis con IA → URL base_                         |

El mock local usado para este módulo responde a las llamadas de Fastly (ACL, diccionario, snippet dinámico) y de
Cloudflare (listas de IPs, operaciones masivas, rulesets); sus interruptores de fallo (p. ej. `fastly_snippet`,
`cf_allow_list`, `cf_waf_allow`) simulan que falta el snippet, la lista o el permiso.

Así se prueban, sin tocar servicios reales, la comprobación previa, el bloqueo y el desbloqueo, la caducidad, la
conciliación, el fallo cerrado del verificador y las respuestas inválidas o truncadas de la IA. Para los emails, usar
un capturador SMTP local (p. ej. MailHog).

![Bandeja de MailHog](../img/mailhog-inbox.png)

*Email de alerta capturado por MailHog durante una prueba local.*

**Calidad**: ejecutar PHPCS con el estándar elegido y PHPStan a nivel 5. Desde la raíz de Magento,
usar la ruta real del módulo en `MODULE_DIR` y el estándar instalado en `PHPCS_STANDARD`:

```bash
vendor/bin/phpcs --standard="$PHPCS_STANDARD" "$MODULE_DIR"
vendor/bin/phpstan analyse -l 5 "$MODULE_DIR"
```

## Principios que no hay que romper

- **Guardar primero**: el cuerpo se guarda tal cual antes de interpretarlo; todo lo demás se puede reprocesar.
- **Nada del payload es de confianza**: se valida campo a campo, y lo que no valida se descarta y se cuenta.
- **La IA no nombra objetivos**: ve referencias, y los valores que acaban en una acción o en un snippet los pone el
  código desde datos normalizados.
- **Fallar cerrado**: sin IA válida, sin un verificador independiente que confirme el tráfico, o con una
  comprobación previa fallida, no hay bloqueo automático. Sin certeza, se notifica y decide una persona.
- **Automático solo lo inequívoco**: una sola dirección (nunca un rango), rutas que la regla reconoce en la ruta
  misma, nombres de bot que no son navegadores, buscadores ni librerías HTTP. Lo demás es una sugerencia.
- **Solo lo suyo**: el módulo solo modifica o borra entradas remotas con su marca `aisentinel:<id>`.
- **Acciones solo sobre alertas abiertas**; un cierre nunca bloquea.
- **Idioma**: código, comentarios y textos de UI en inglés, con traducciones en `i18n/`; la documentación, en español.

**Otros documentos:**

- [Inicio](README.md)
- [Instalación y configuración](INSTALACION.md)
