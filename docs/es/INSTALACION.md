<!--
Copyright (c) 2026-present Rubén García Rodela
Licensed under the Open Software License version 3.0
SPDX-License-Identifier: OSL-3.0
-->

# Instalación y configuración

**Índice:**

- [Instalación](#instalación)
- [Activación recomendada](#activación-recomendada)
- [Configuración](#configuración)
- [Fuentes y webhook](#fuentes-y-webhook)
- [Reglas y niveles de severidad](#reglas-y-niveles-de-severidad)
- [Notificaciones](#notificaciones)
- [Análisis con IA](#análisis-con-ia)
- [Guía de mitigación](#guía-de-mitigación)
- [Bloqueo en un clic: backends](#bloqueo-en-un-clic-backends)
- [Fastly: preparación y bloqueo en un clic](#fastly-preparación-y-bloqueo-en-un-clic)
- [nginx: preparación](#nginx-preparación)
- [Cloudflare: preparación](#cloudflare-preparación)
- [Bloqueo automático](#bloqueo-automático)
- [Pruebas en local](#pruebas-en-local)
- [Validación en un entorno real](#validación-en-un-entorno-real)

---

## Instalación

1. Instalar el módulo con Composer desde [Packagist](https://packagist.org/packages/magelion/ai-sentinel) y
   activarlo. El paquete [`magelion/ai-sentinel`](https://packagist.org/packages/magelion/ai-sentinel) declara la
   dependencia [`magelion/admin`](https://packagist.org/packages/magelion/admin) (`MageLion_Admin`), por lo que
   Composer instala ambos. Ejecutar desde la raíz de Magento:
    ```bash
    composer require magelion/ai-sentinel
    bin/magento module:enable MageLion_Admin MageLion_AiSentinel
    bin/magento setup:upgrade
    bin/magento cache:flush
    ```
2. Comprobar que el cron de Magento está activo y que el consumidor de la cola `magelion.aisentinel.event.process`
   se lanza (en Adobe Commerce Cloud, con `CRON_CONSUMERS_RUNNER`).
3. La configuración está en _Tiendas → Configuración → MAGELION EXTENSIONS → AI Sentinel_, solo en ámbito global:
   el módulo protege toda la instalación (el borde está delante de todas las tiendas).

Todo viene **desactivado** por defecto: el webhook responde 403 hasta que se activan el módulo y una fuente con su
secreto.

## Activación recomendada

Por pasos, validando cada uno antes del siguiente. `bin/magento magelion:aisentinel:doctor` resume en cualquier
momento qué está listo, qué falta por configurar y qué no soporta el entorno (`--offline` evita las llamadas al
proveedor de IA y a la CDN; `--format=json` para scripts y monitorización):

1. **Ingesta**: activar el módulo y la fuente, configurar el webhook en la herramienta de monitorización y
   comprobar que las alertas llegan y se normalizan bien (ficha de la alerta).
2. **Reglas y emails**: ajustar niveles, reglas y ajustes por condición, y activar las notificaciones.
3. **IA**: configurar el proveedor, revisar unos días los veredictos junto a las reglas y ajustar el contexto de
   negocio.
4. **Guía de mitigación**: elegir la plataforma de borde del proyecto.
5. **Bloqueo en un clic**: elegir el backend (Fastly, nginx o Cloudflare), prepararlo, comprobarlo con
   `magelion:aisentinel:block:check` y probar con IPs de documentación.
6. **Bloqueo automático**: primero en **dry-run** durante días, revisando lo «Simulado»; después en real, con
   la verificación de la fuente activada (New Relic, Loki o Elasticsearch).

## Configuración

| Grupo                             | Campo                                                                                          | Por defecto                                                           |
| --------------------------------- | ---------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| General                           | Activado                                                                                       | No                                                                    |
| General                           | Máximo de eventos aceptados por minuto, por fuente (0 = sin límite)                            | 60                                                                    |
| General                           | Cabecera con la IP del cliente (vacío = IP de la conexión)                                     | —                                                                     |
| General                           | Máximo de alertas procesadas en línea a la vez (0 = todo a la cola)                            | 4                                                                     |
| Procesado                         | Procesar cada alerta nada más recibirla                                                        | Sí                                                                    |
| Fuente: New Relic / Grafana / Kibana / JSON genérico | Activada                                                                                       | No                                                                    |
| Fuente                            | Cabecera de autenticación                                                                      | `X-AiSentinel-Token`                                                  |
| Fuente                            | Secreto compartido (cifrado; vacío = todo 403)                                                 | —                                                                     |
| Fuente                            | IPs remitentes permitidas (IPs o CIDR; opcional)                                               | —                                                                     |
| Fuente                            | Tamaño máximo del payload (KB)                                                                 | 256                                                                   |
| Análisis                          | Nivel por prioridad CRITICAL / HIGH / MEDIUM / LOW / sin prioridad                             | alto / medio / bajo / info / bajo                                     |
| Análisis                          | Ajustes por condición (`texto = nivel`, uno por línea)                                         | —                                                                     |
| Análisis                          | Nivel máximo de la evidencia no atribuida a una IP                                             | medio                                                                 |
| Análisis                          | Nivel y patrones de cada regla                                                                 | ver [reglas](#reglas)                                                 |
| Análisis con IA                   | Activado, proveedor, URL base, modelo, clave de API (cifrada)                                  | No, OpenAI-compatible, —, —, —                                        |
| Análisis con IA                   | Salida estructurada (OpenAI-compatible)                                                        | Esquema JSON estricto                                                 |
| Análisis con IA                   | Tiempo máximo / tokens de respuesta / temperatura                                              | 30 s / 1500 / 0                                                       |
| Análisis con IA                   | Severidad mínima para analizar                                                                 | medio                                                                 |
| Análisis con IA                   | Máximo de llamadas / tokens por hora (0 = sin límite)                                          | 30 / 300000                                                           |
| Análisis con IA                   | Direcciones IP enviadas al proveedor                                                           | solo el prefijo de red                                                |
| Análisis con IA                   | Contexto de negocio                                                                            | —                                                                     |
| Guía de mitigación                | Activada / plataforma de borde                                                                 | Sí / Fastly                                                           |
| Guía de mitigación                | Severidad mínima para proponer un bloqueo (sin IA)                                             | alto                                                                  |
| Guía de mitigación                | Revisar los bloqueos tras (días)                                                               | 30                                                                    |
| Guía de mitigación                | ACLs y diccionario de Fastly, fichero de nginx, ACL de Varnish, IP set de AWS, notas de «otra» | `magelion_blocklist`, `magelion_allowlist`, `magelion_block_rules`... |
| Bloqueo en un clic                | Activado / backend de bloqueo (`fastly`, `nginx`, `cloudflare` o el de un módulo de extensión) | No / `fastly`                                                         |
| Bloqueo en un clic                | Duración por defecto / máxima, avisar de pedidos recientes                                     | 24 h / 90 días / 90                                                   |
| Bloqueo en Fastly                 | Credenciales (las de `Fastly_Cdn` o propias: servicio y token cifrado)                         | Las de `Fastly_Cdn`                                                   |
| Bloqueo en Fastly                 | URL de la API (solo para un doble de pruebas)                                                  | `https://api.fastly.com`                                              |
| Bloqueo en Fastly                 | Snippet VCL de reglas de ruta (dinámico)                                                       | `magelion_path_rules`                                                 |
| Bloqueo en nginx                  | Fichero de bloqueos / espera máxima de la recarga (s)                                          | `var/aisentinel/nginx-blocklist.conf` / 60                            |
| Bloqueo en nginx                  | Fichero de allowlist / fichero de reglas de ruta                                               | `var/aisentinel/nginx-allowlist.conf` / `var/aisentinel/nginx-path-rules.conf` |
| Bloqueo en Cloudflare             | ID de cuenta, ID de zona, token de API (cifrado), nombre de la lista, URL de la API            | —, —, —, `aisentinel_blocklist`, `https://api.cloudflare.com/client/v4` |
| Bloqueo en Cloudflare             | Nombre de la lista de IPs de la allowlist                                                      | `aisentinel_allowlist`                                                |
| Reglas de ruta                    | Activado                                                                                       | No                                                                    |
| Bloqueo automático                | Activado / modo                                                                                | No / dry-run                                                          |
| Bloqueo automático                | Severidad mínima de la IP / confianza mínima de la IA                                          | crítico / 0,9                                                         |
| Bloqueo automático                | Exigir que la IA recomiende bloquear                                                           | No                                                                    |
| Bloqueo automático                | Circuit breaker (bloqueos automáticos por hora)                                                | 10                                                                    |
| Bloqueo automático                | Duración según reincidencia (horas)                                                            | 24,168,720                                                            |
| Bloqueo automático                | Bloquear también las rutas sondeadas / los user agents que elija la IA                         | Sí / No                                                               |
| Verificación en New Relic         | Activada, región, ID de cuenta, clave de usuario (cifrada)                                     | No, US, —, —                                                          |
| Verificación en New Relic         | NRQL / mínimo de peticiones confirmadas                                                        | ver [verificación](#verificación-en-new-relic) / 50                   |
| Verificación en Loki              | Activada, fuentes, URL, tenant, autenticación, LogQL, mínimo de peticiones                     | No, `grafana,generic`, `http://loki:3100`, —, ninguna, ver [Loki](#verificación-en-loki), 20 |
| Verificación en Elasticsearch     | Activada, fuentes, URL, índice, autenticación, TLS, campos de IP y fecha, ventana, mínimo      | No, `kibana,generic`, —, `logs-*`, ninguna, Sí, `client.ip`, `@timestamp`, 15 min, 20 |
| Notificaciones                    | Activadas, destinatarios (separados por comas), remitente                                      | No, —, contacto general                                               |
| Notificaciones                    | Acción por nivel: info / bajo / medio / alto / crítico                                         | nada / resumen / email / email / email                                |
| Notificaciones                    | Enviar email al cerrarse una alerta                                                            | No                                                                    |
| Notificaciones                    | Máximo de emails de alerta por hora; el resto va al resumen (0 = sin límite)                   | 20                                                                    |
| Notificaciones                    | Programación del resumen (cron, en la zona horaria del servidor)                               | `0 7 * * *`                                                           |
| Notificaciones                    | Plantillas de email de alerta y de resumen                                                     | las del módulo                                                        |
| Retención                         | Eventos / alertas / auditoría (días; 0 = siempre)                                              | 90 / 365 / 365                                                        |

Los campos con valores estructurados se validan al guardar (IPs, CIDR, emails, expresiones regulares y ajustes por
condición): un error tipográfico se detecta en el admin, no más tarde.

![Configuración de AI Sentinel](../img/admin-system-config.png)

*Configuración de AI Sentinel en Tiendas → Configuración → MAGELION EXTENSIONS → AI Sentinel.*

## Fuentes y webhook

| Método | URL                                                                                                  |
| ------ | ---------------------------------------------------------------------------------------------------- |
| `POST` | `https://<dominio de la tienda>/aisentinel/webhook/receive/source/<código>` (`newrelic`, `grafana`, `kibana` o `generic`) |

| Código | Significado                                                                                                                                                          |
| ------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `202`  | Guardado y en proceso (`{"status":"accepted","event_id":N}`)                                                                                                         |
| `200`  | Ese mismo cuerpo ya se había recibido (`duplicate`)                                                                                                                  |
| `403`  | Módulo o fuente desactivados, fuente desconocida, secreto incorrecto o IP no permitida. Siempre el mismo cuerpo, para no revelar cuál de ellos es. No se guarda nada |
| `400`  | El cuerpo no es un objeto JSON                                                                                                                                       |
| `413`  | Supera el tamaño máximo de la fuente                                                                                                                                 |
| `429`  | Se superó el máximo de eventos por minuto (`Retry-After: 60`)                                                                                                        |
| `500`  | Error inesperado; no se guardó nada y la fuente reintentará                                                                                                          |

- **Autenticación**: el secreto va en la cabecera configurada. Si su valor empieza por `Bearer `, el prefijo se
  ignora, así que también sirve la autenticación _Bearer token_ con la cabecera `Authorization`.
- **IPs remitentes permitidas**: se comparan con la IP de la conexión o, si se configura _Cabecera con la IP del
  cliente_, con la que pone la CDN o el balanceador en esa cabecera (en Fastly, `Fastly-Client-IP`). Nunca se usa
  `X-Forwarded-For`, porque la escribe el propio cliente. Detrás de una CDN sin configurar esa cabecera, la IP de la
  conexión es la de la CDN, no la de la herramienta. Antes de rellenarlas, mirar la columna _IP remitente_ de un
  envío real en _Eventos recibidos_.
- **Límites**: cada fuente tiene su propio contador de eventos por minuto, hay un tope de emails de alerta por hora
  (el resto va al resumen; los de bloqueo automático se envían siempre) y un máximo de alertas procesadas en línea a
  la vez. Acotan el daño si un secreto se filtrara.
- **El secreto**: usar una cabecera propia (`X-AiSentinel-Token`, la de por defecto) mejor que `Authorization`, que
  algunos proxies registran; rotarlo periódicamente y siempre tras probar con un inspector de peticiones (cambiarlo
  en la fuente y en el módulo a la vez).
- **Un aviso sin `state` se rechaza** (queda como evento rechazado): tratar un cierre como una apertura es justo
  lo que no puede pasar.

Qué hace el módulo con cada aviso (`outcome` del evento):

| Resultado             | Cuándo                                             | Consecuencias                                       |
| --------------------- | -------------------------------------------------- | --------------------------------------------------- |
| `opened`              | Primera notificación, abierta                      | Análisis, notificación y, si procede, acciones      |
| `updated`             | Otra notificación abierta de una alerta ya abierta | Sujetos nuevos, si los hay, se añaden y se analizan |
| `closed`              | Cierre de una alerta abierta                       | Solo notificación (configurable)                    |
| `closed_without_open` | Cierre de una alerta cuya apertura nunca llegó     | Se avisa como si fuera una apertura; nunca acciones |
| `late_open`           | Apertura que llega después del cierre              | Informativo                                         |
| `repeated_close`      | Otro cierre de una alerta ya cerrada               | Nada                                                |
| `rejected`            | El payload no se puede normalizar                  | Se revisa en _Eventos recibidos_                    |

![Eventos recibidos](../img/admin-received-events.png)

*Eventos recibidos: cada envío del webhook con su estado, resultado y alerta asociada.*

### New Relic

1. Generar un secreto largo (p. ej. `openssl rand -hex 32`), guardarlo en la fuente y activarla.
2. En New Relic → _Alerts → Destinations_ → **Webhook**: URL del endpoint con `source/newrelic` y la autorización.
   Sirve _Custom headers_ con `X-AiSentinel-Token` o _Bearer token_, poniendo `Authorization` en _Cabecera de
   autenticación_ del módulo. New Relic envía el webhook con el user agent `New Relic`; si el borde bloquea
   user agents, que no lo corte.
3. En el workflow de las alertas de tráfico, añadir un canal con ese destino y esta plantilla de payload:

```handlebars
{ "schema_version": "1", "issue_id":
{{json issueId}}, "trigger":
{{json triggerEvent}}, "state":
{{json state}}, "priority":
{{json priority}}, "title":
{{json annotations.title.[0]}}, "condition":
{{json accumulations.conditionName}}, "condition_id":
{{json accumulations.conditionFamilyId}}, "policy":
{{json accumulations.policyName}}, "client_ip":
{{json accumulations.tag.client_ip}}, "ja3_fingerprint":
{{json accumulations.tag.ja3_fingerprint}}, "user_agent":
{{json accumulations.tag.request_user_agent}}, "opened_at":
{{createdAt}}, "updated_at":
{{updatedAt}}, "issue_url":
{{json issuePageUrl}}, "ip_profile":
{{json ipProfile}}, "ip_top_urls":
{{json ipTopUrls}}
}
```

- **`state` es obligatorio.** Usar `{{ json ... }}` en todos los textos, para que comillas y acentos no rompan el
  JSON.
- Los `tag.*` son las facetas de las condiciones (`FACET client_ip`, etc.). Ajustar los nombres a los de las
  condiciones del proyecto.
- **`ipProfile` e `ipTopUrls` son enriquecimientos del workflow**, no del mensaje: _Alerts → Workflows →_ el
  workflow → _Enrich your data_ → _Add query_, con esos nombres (New Relic admite 2 por workflow). Añadir esas dos
  líneas a la plantilla **solo cuando existan**: si no, salen vacías o rompen el JSON. Ejemplos de NRQL para logs
  de CDN (adaptar los nombres de los atributos a los del proyecto):

```sql
-- ipProfile: resumen de tráfico por IP
FROM Log SELECT count(*) AS 'reqs', uniqueCount(url) AS 'urls',
  percentage(count(*), WHERE status = 404) AS 'pct404',
  percentage(count(*), WHERE status = 403) AS 'pct403',
  percentage(count(*), WHERE cache_status IN ('MISS','PASS')) AS 'pctOrigin',
  latest(request_user_agent) AS 'ua', uniqueCount(request_user_agent) AS 'uas',
  latest(ja4_fingerprint) AS 'ja4', latest(geo_country_code) AS 'country'
WHERE client_ip IN {{accumulations.tag.client_ip}}
FACET client_ip SINCE 30 minutes ago LIMIT 10
```

```sql
-- ipTopUrls: URLs pedidas por IP (lo que usan las reglas)
FROM Log SELECT count(*)
WHERE client_ip IN {{accumulations.tag.client_ip}}
FACET client_ip, status, request, url SINCE 30 minutes ago LIMIT 30
```

- Si el editor no deja ejecutar la query con la variable, ejecutarla antes con una IP literal, guardar y volver a
  poner la variable.
- New Relic envía cada enriquecimiento como `{"accumulations": {...}, "result": [filas]}`; el lector lo admite, y
  también una lista de filas directa. En el _Send test notification_ suelen llegar vacíos (datos de ejemplo); se
  ven con un issue real.
- **Plantilla por defecto de New Relic**: si se deja la que propone New Relic (`id`, `issueUrl`,
  `impactedEntities`, `createdAt`...), el adaptador también la entiende y toma las IPs de `impactedEntities` (llegan
  como `1.2.3.4_`). Pero no trae enriquecimientos: las reglas no encuentran evidencia. Usar la de arriba.
- El lector acepta indistintamente listas o valores sueltos y trata `"N/A"` y `""` como vacíos. Si las alertas se
  agrupan por condición, un issue puede acumular varias IPs y un cierre puede traer IPs nunca avisadas; el módulo
  las detecta. Es preferible configurar la política con «un issue por condición y señal».

### Grafana y Kibana (formato nativo)

- **Grafana** (`source/grafana`): punto de contacto Webhook con el cuerpo **por defecto**, sin plantilla. Los datos
  salen de las etiquetas de la regla (`client_ip`, `user_agent`, `uri`, `status`, `priority`...) y del valor
  evaluado de la consulta. La resolución cierra la alerta (el id es el mismo en `firing` y `resolved`).
- **Kibana** (`source/kibana`): conector Webhook con el cuerpo documentado y una acción «por cada alerta» más otra
  en «Recuperado». Pensado para la regla _Elasticsearch query_ agrupada por `client.ip`; lee IPs, URLs, estados y
  user agents de los documentos (`context.hits`, campos ECS).

Configuración, cuerpo de Kibana y tabla de campos: [FUENTES_GRAFANA_KIBANA.md](FUENTES_GRAFANA_KIBANA.md).

Condiciones de alerta listas para New Relic, Grafana y Kibana (avalanchas de peticiones, sondeo de `.env`, patrones
de exploits, escáneres, fuerza bruta, card testing...) y cómo hacer que lleven evidencias:
[EJEMPLOS_ALERTAS.md](EJEMPLOS_ALERTAS.md).

### Fuente genérica (Grafana, Elastic, Datadog...)

Para cualquier herramienta cuyo cuerpo de webhook se pueda personalizar: se envía a `source/generic` con **el mismo
esquema**, en su propio grupo de configuración y con su propio secreto.

| Campo                                              | Obligatorio | Contenido                                                                                                                           |
| -------------------------------------------------- | ----------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `issue_id`                                         | Sí          | Id estable de la alerta, el mismo en la apertura y el cierre (`[A-Za-z0-9._:-]`, hasta 128)                                         |
| `state`                                            | Sí          | Abierta: `open`, `firing`, `active`, `triggered`, `alert`, `activated`, `created`. Cerrada: `closed`, `resolved`, `recovered`, `ok` |
| `priority`                                         | No          | `CRITICAL`, `HIGH`, `MEDIUM` o `LOW`                                                                                                |
| `title`, `condition`                               | No          | Textos descriptivos (la condición admite ajustes de nivel)                                                                          |
| `client_ip`                                        | Recomendado | IP o lista de IPs                                                                                                                   |
| `user_agent`, `ja3_fingerprint`, `ja4_fingerprint` | No          | Valor o lista                                                                                                                       |
| `opened_at`, `updated_at`                          | No          | Epoch (s o ms) o fecha ISO 8601 (`updated_at` del cierre = hora de cierre)                                                          |
| `ip_profile`                                       | No          | Filas `{client_ip, reqs, pct404, pctOrigin, ua, country...}` por IP                                                                 |
| `ip_top_urls`                                      | No          | Filas `{client_ip, url, status, count}`: URLs pedidas por IP                                                                        |

Ejemplos orientativos, a adaptar a la versión de cada herramienta:

- **Grafana** (contact point webhook con plantilla de cuerpo, agrupando por la etiqueta `client_ip`):
    ```text
    {"issue_id": "{{ .GroupKey }}", "state": "{{ .Status }}", "priority": "HIGH",
     "title": "{{ .CommonLabels.alertname }}", "condition": "{{ .CommonLabels.alertname }}",
     "client_ip": "{{ .CommonLabels.client_ip }}"}
    ```
- **Elastic / Kibana** (conector webhook, una acción al activarse y otra al recuperarse, agrupando por `client.ip`):
    ```text
    {"issue_id": "{{alert.uuid}}", "state": "active", "priority": "CRITICAL",
     "title": "{{rule.name}}", "condition": "{{rule.name}}", "client_ip": "{{alert.id}}"}
    ```
    y en la acción de recuperación, `"state": "recovered"`.

## Reglas y niveles de severidad

Cada alerta se analiza de nuevo entera con cada aviso (es determinista y barato):

1. **Nivel base**: el configurado para la prioridad de la fuente, salvo que un _ajuste por condición_ coincida con el
   nombre de la condición (p. ej. `High volume = low`), que lo sustituye hacia arriba o hacia abajo.
2. **Reglas**: cada regla que encuentra evidencia sube el nivel al suyo. Nunca lo bajan ni bloquean nada por sí
   solas.
3. **Por sujeto**: cada IP tiene su propio nivel. La evidencia de una IP solo sube esa IP. La que la fuente no
   atribuye a ninguna IP (listas de URLs de todo el tráfico) sube la alerta como máximo al nivel configurado (medio
   por defecto), porque puede ser de otro cliente. Si la alerta tiene una sola IP, esa evidencia también cuenta para
   ella.

### Reglas

| Regla                                                 | Nivel por defecto | Qué busca                                                                                                                  |
| ----------------------------------------------------- | ----------------- | -------------------------------------------------------------------------------------------------------------------------- |
| Ficheros de secretos o configuración (`secret_probe`) | crítico           | `.env` en cualquier ruta, `service-account.json`, `*-key.json`, `.git/`, `app/etc/env.php`, `phpinfo.php`, copias de BD... |
| Webshells o exploits (`webshell_probe`)               | crítico           | PHP de nombre hexadecimal, nombres de webshell conocidos, `eval-stdin.php`, `../../`                                       |
| Otras plataformas (`foreign_cms_probe`)               | alto              | Rutas y parámetros de WordPress (`wp-*`, `?page_id=`, `rest_route=`), PrestaShop, Joomla, phpMyAdmin                       |
| User agent de librería o vacío (`library_user_agent`) | medio             | `python-requests`, `curl`, `Go-http-client`... o ningún user agent                                                         |
| Alto porcentaje de 404 (`error_ratio`)                | medio             | IP con ≥ 80 % de 404 sobre ≥ 100 peticiones                                                                                |

Los patrones son expresiones regulares editables (una por línea, sin delimitadores, sin distinguir mayúsculas; `#`
para comentarios). Cada regla se puede desactivar. Tras cambiar reglas o niveles, recalcular las alertas guardadas
(no envía emails):

```bash
bin/magento magelion:aisentinel:analyze --all
```

![Hallazgos de las reglas](../img/admin-alert-detail-findings.png)

*Hallazgos de las reglas en la ficha de la alerta (`Library or empty user agent`, nivel medio).*

## Notificaciones

La acción de cada nivel es **nada** (solo registro), **resumen** (email programado) o **email en el momento**.
Todos los emails van a la misma lista de destinatarios y enlazan a la ficha del admin: nunca llevan enlaces que
actúen por sí solos.

| Situación                                                                      | Email                                                                  |
| ------------------------------------------------------------------------------ | ---------------------------------------------------------------------- |
| Alerta nueva con nivel de email                                                | «Nueva alerta»                                                         |
| Cierre sin apertura previa, con nivel de email                                 | Como si fuera una apertura, aunque el email de cierre esté desactivado |
| Alerta ya avisada que sube de nivel, o aparece una IP nueva con nivel de email | «Alerta actualizada»                                                   |
| Cierre que trae IPs de las que nadie fue avisado, con nivel de email           | «Alerta cerrada con sujetos que nunca se notificaron»                  |
| Cierre de una alerta que se avisó                                              | Solo con _Enviar email al cerrarse una alerta_ = Sí                    |
| Alerta nueva con nivel de resumen                                              | Va al siguiente resumen                                                |
| Bloqueo automático real                                                        | Siempre, con «BLOQUEADO» en el asunto                                  |

Un aviso idéntico o repetido no genera emails. Si el envío falla, se reintenta con el cron de rescate hasta 3 veces;
el estado de notificación se ve en la ficha. Los emails se envían con el transporte de correo de Magento, en el
ámbito global y en su idioma. Las plantillas _AI Sentinel Alert_ y _AI Sentinel Digest_ se personalizan en
_Marketing → Plantillas de email_. Con la IA y la guía de mitigación activas, el email incluye el análisis y cómo
mitigarlo.

![Email de alerta](../img/mailhog-email.png)

*Email de alerta capturado con MailHog: resumen, sujetos, hallazgos, bloqueo automático y análisis con IA.*

## Análisis con IA

Tras las reglas y antes del email, un LLM da un veredicto por sujeto: `malicious`, `suspicious`, `legitimate` o
`unknown`, con confianza, motivos, acción recomendada, alcance y tipo de mitigación. **Nunca cambia el nivel ni la
decisión de enviar emails.** Su veredicto solo lo usan la guía de mitigación (tipo de mitigación) y el bloqueo
automático.

- **Cuándo**: en la apertura, las actualizaciones y los cierres sin apertura, si el nivel llega al mínimo. Si los
  datos no han cambiado desde el último análisis válido, no se vuelve a llamar.
- **Proveedores**: OpenAI-compatible (OpenAI, LiteLLM, Azure, vLLM...), con esquema JSON estricto, modo JSON o esquema
  descrito en el prompt; y Anthropic, con una herramienta forzada. No se siguen redirecciones.
- **Validación**: la respuesta se valida en PHP. Referencias desconocidas se ignoran, lo que no valida pasa a
  `unknown`, `block` solo se admite para una IP maliciosa y nunca hay alcance de bloqueo para huellas o user agents.
- **Prompt injection**: las instrucciones (y el _contexto de negocio_, que es de confianza) van separadas de los
  datos, que se envían como JSON marcado como no confiable. Los sujetos se identifican con referencias: la IA no
  puede nombrar IPs.
- **Privacidad**: las IPs son datos personales y el proveedor actúa como encargado del tratamiento. Por defecto
  solo se envía el prefijo de red (`/24` en IPv4, `/48` en IPv6), también dentro de títulos y contexto. Se puede
  enviar la IP completa o solo la referencia.
- **Presupuesto**: máximo de llamadas y de tokens por hora. El límite de tokens de respuesta crece con el número de
  sujetos. Cada intento se guarda (correcto, inválido, con error u omitido) con modelo, tokens y latencia.
- **Varios análisis por alerta**: el último _oficial_ válido (modelo configurado) es el veredicto de la alerta. Las
  _comparaciones_ con otros modelos se guardan al lado y nunca deciden nada; la ficha los compara en una matriz.
- **Contexto de negocio**: texto libre que la IA recibe como instrucciones de confianza. Es la palanca para
  adaptar el criterio al negocio. Por ejemplo: «los crawlers de IA con mucho volumen se bloquean por user agent»,
  «los clientes piden desde oficinas detrás de NAT» o «nuestro ERP conecta desde 198.51.100.0/24».

![Análisis con IA en la ficha de la alerta](../img/admin-alert-detail-ai.png)

*Análisis con IA en la ficha de la alerta: análisis oficiales por sujeto, matriz de veredictos y motivos.*

**Elección del modelo**: conviene un modelo _sin_ razonamiento extendido y con salida estructurada. Los modelos de
razonamiento gastan muchos tokens pensando, cortan el JSON con límites normales y tardan más. Contrastar modelos con
alertas reales:

```bash
bin/magento magelion:aisentinel:ai-analyze 41 42 43 --model=modelo-a,modelo-b --details
bin/magento magelion:aisentinel:ai-analyze 41 --show-prompt
```

## Guía de mitigación

Cada alerta incluye, en la ficha y en el email (hasta 3 sujetos), qué hacer con cada sujeto en la plataforma
configurada: **bloquear la IP**, **bloquear el user agent**, **bloquear las rutas sondeadas**, **limitar el ritmo**,
**vigilar** o **nada**.

- Con IA, el tipo lo elige la IA, que conoce la plataforma y explica el motivo y el riesgo. Un veredicto
  `legitimate` implica «nada».
- Sin IA, las reglas son conservadoras: solo proponen bloquear una IP con evidencia dura atribuida a ella
  (secretos, webshells u otras plataformas) y con el nivel mínimo configurado.
- Plataformas: **Fastly**, **Cloudflare**, **nginx**, **Apache**, **Varnish** propio, **AWS WAF** y **otra** (muestra las
  notas del administrador sobre cómo se bloquea en el proyecto). Cada guía da requisitos, pasos (pantalla o
  comando), cómo deshacerlo y notas.
- Los valores los pone el código: la IP o el CIDR salen del sujeto normalizado. Un user agent o una ruta solo se
  insertan en un snippet si sus caracteres son seguros; si no, se usa un marcador y se explica por qué.

![Guía de mitigación en la ficha de la alerta](../img/admin-alert-detail-mitigation.png)

*Guía de mitigación en la ficha de la alerta: pasos para nginx, cómo deshacerlo y estado actual del bloqueo.*

## Bloqueo en un clic: backends

El bloqueo en un clic, el del CLI y el automático ejecutan el bloqueo en el **backend de bloqueo** elegido en
_Bloqueo en un clic → Backend de bloqueo_. Las salvaguardas (rangos privados, la [allowlist](#allowlist), pedidos recientes,
user agents de navegador, rutas vitales...), la caducidad, la conciliación, el historial y la auditoría son comunes;
cada backend solo escribe y borra sus entradas y comprueba que de verdad se aplican.

| Backend      | IPs                                         | Reglas (bot, user agent, huella, ruta) | Dónde se aplica                                                | Se aplica en      |
| ------------ | ------------------------------------------- | -------------------------------------- | -------------------------------------------------------------- | ----------------- |
| `fastly`     | Edge ACL `magelion_blocklist`               | Edge Dictionary `magelion_block_rules` | En el borde, antes de la caché                                 | Segundos          |
| `nginx`      | Fichero `geo` que nginx incluye             | No                                     | En nginx: lo servido por una caché delante (Varnish, CDN) no   | La recarga (≈2 s) |
| `cloudflare` | Lista de IPs de la cuenta + regla WAF       | No                                     | En el borde, antes de la caché                                 | Segundos          |

Los tres backends soportan también la [allowlist](#allowlist) (ACL de Fastly `magelion_allowlist`, fichero `geo` de
nginx, lista de IPs de Cloudflare) y las [reglas de ruta](#reglas-de-ruta) (snippet VCL dinámico de Fastly, fichero
`map` de nginx, regla WAF personalizada de Cloudflare).

- **Comprobación**: `bin/magento magelion:aisentinel:block:check [--backend=<código>]` (solo lee) dice si el backend
  está listo para IPs y para reglas. En el admin, _Bloqueos en el borde → Comprobar ahora_. La ficha de la alerta
  nunca llama al backend: usa la última comprobación (cacheada 15 min). `magelion:aisentinel:fastly:check` se
  mantiene por compatibilidad.
- **Cambiar de backend** no pierde nada: cada bloqueo guarda dónde se aplicó (`target`), y la caducidad, el
  desbloqueo y la conciliación lo retiran del backend donde está aunque ya no sea el activo.
- **Reglas**: con un backend que no las admite, no se ofrecen los botones de regla y el bloqueo automático de rutas
  y user agents se omite (las IPs siguen bloqueándose).
- **Otro backend** (Akamai, AWS WAF, Apache...): se añade desde un módulo de extensión sin tocar este, ver
  [DESARROLLO.md](DESARROLLO.md#añadir-un-backend-de-bloqueo).

## Fastly: preparación y bloqueo en un clic

### Preparación del servicio (una sola vez)

Crear en Fastly (_Tiendas → Configuración → Avanzado → Sistema → Caché de página completa → Fastly Configuration_,
o desde el panel de Fastly), con los nombres configurados en la guía de mitigación:

1. Edge ACL **`magelion_blocklist`**: IPs bloqueadas (la rellena el módulo).
2. Edge ACL **`magelion_allowlist`**: IPs que nunca se bloquean (ERP, oficinas, pasarelas de pago, monitorización).
3. Edge Dictionary **`magelion_block_rules`**: reglas de bloqueo que no son IPs (la rellena el módulo).
4. Snippets VCL de tipo `recv`, incluidos en el módulo:
    - [`docs/fastly/magelion_ip_blocklist.vcl`](../fastly/magelion_ip_blocklist.vcl): bloquea las IPs de la ACL.
    - [`docs/fastly/magelion_block_rules.vcl`](../fastly/magelion_block_rules.vcl): bloquea las reglas del diccionario.
5. Solo para las [reglas de ruta](#reglas-de-ruta): un snippet VCL **dinámico** de tipo `recv` llamado
   **`magelion_path_rules`** con el contenido inicial de
   [`docs/fastly/magelion_path_rules.vcl`](../fastly/magelion_path_rules.vcl). El módulo reescribe su contenido (sin
   versión nueva).

Crear ACLs, diccionarios y snippets genera y activa una versión nueva del servicio: **probar antes en un servicio de
staging**. Después, añadir o quitar entradas de las ACLs y del diccionario no crea versión: se aplica en segundos.
Si el servicio no admite `tls.client.ja4`, quitar esa línea del snippet de reglas.

### Bloqueo en un clic

Con _Plataforma de borde = Fastly_, _Bloqueo en un clic = Sí_ y _Backend de bloqueo = Fastly_, la ficha de cada alerta muestra, en la guía de
mitigación:

- **Bloquear ahora en Fastly** para cada IP (duración, motivo y botón);
- **Bloquear por regla en Fastly** para los user agents, huellas y rutas de la alerta.

Si ya está bloqueado, el panel lo dice y ofrece desbloquear. En _Bloqueos en el borde_ está el historial, el
desbloqueo masivo y la comprobación de la conexión.

| Regla (clave del diccionario) | Bloquea                                                                                                                     | Ejemplo                                   |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------- |
| `uatoken:<bot>`               | El nombre del bot en cualquier versión y desde cualquier IP (primer producto del user agent o el que sigue a `compatible;`) | `uatoken:gptbot`                          |
| `ua:<user agent>`             | El user agent exacto, en minúsculas (`ua:` a secas = sin user agent)                                                        | `ua:python-httpx/0.28.1 (examplebot/1.0)` |
| `ja3:` / `ja4:`               | Una huella TLS                                                                                                              | `ja3:<md5>`                               |
| `path:<ruta>`                 | Una ruta exacta, sin query string                                                                                           | `path:/.env`                              |

Qué se comprueba antes de cada bloqueo, lo pida el admin, el CLI o el bloqueo automático:

| Comprobación                                                                                                     | Si falla                                                                                                                       |
| ---------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| Credenciales, versión activa, que la ACL (o el diccionario) existe y que **el VCL activo lo usa**                | No se ofrece el botón y no se bloquea: una entrada que ningún VCL lee no bloquea nada. IPs y reglas se comprueban por separado |
| Solo una IP (`/32`, `/128`) o un `/64` de IPv6                                                                   | Rechazado                                                                                                                      |
| Rangos privados e internos                                                                                       | Rechazado siempre                                                                                                              |
| La [allowlist](#allowlist) del módulo y la ACL de permitidas de Fastly                                           | Rechazado siempre                                                                                                              |
| Pedidos desde esa IP en los últimos N días                                                                       | Pide confirmación explícita                                                                                                    |
| Tokens de navegador (`mozilla`, `chrome`...) o rutas vitales de la tienda (`/checkout`, `/customer`, `/rest`...) | Rechazado siempre                                                                                                              |
| Buscadores y bots de previsualización, user agent exacto de navegador, huellas TLS                               | Pide confirmación explícita                                                                                                    |
| Ya hay un bloqueo activo del mismo valor                                                                         | No se duplica: se amplía la caducidad                                                                                          |

- **Solo toca lo suyo**: cada entrada lleva la marca `aisentinel:<id>` (comentario de la ACL o valor del
  diccionario). El módulo nunca modifica ni borra lo que no la lleve.
- **Caducidad** (cron cada 5 min) y **conciliación** (cada hora): cierra los bloqueos cuya entrada se borró a mano en
  Fastly, elimina entradas propias de bloqueos terminados y solo avisa de las desconocidas.
- **La ficha nunca llama a Fastly**: usa la última comprobación (cacheada 15 min); _Comprobar Fastly ahora_ la
  refresca.
- Por CLI:
    ```bash
    bin/magento magelion:aisentinel:block:check
    bin/magento magelion:aisentinel:block 192.0.2.10 --ttl=1 --reason="Prueba"
    bin/magento magelion:aisentinel:block --rule=uatoken:examplebot --ttl=24
    bin/magento magelion:aisentinel:block --unblock=<id>
    ```

## nginx: preparación

Para tiendas sin CDN con API (o detrás de una sin bloqueo): el módulo escribe un fichero con una línea
`<cidr> 1; # aisentinel:<id> alert #<n> <fecha>` por bloqueo, nginx lo carga en un bloque `geo` y responde 403.
Solo IPs: las reglas (user agent, ruta...) requieren lógica en nginx que no se puede escribir de forma segura en un
fichero `geo`.

1. **Fichero**: _Bloqueo en nginx → Fichero de bloqueos_ (por defecto `var/aisentinel/nginx-blocklist.conf`,
   relativo a la raíz de Magento; debe terminar en `.conf`). PHP debe poder escribirlo y nginx leerlo. Las líneas
   sin la marca `aisentinel:` (añadidas a mano) nunca se tocan.
2. **nginx** (bloque `http`, antes del `server` de la tienda):
    ```nginx
    # Behind a proxy or Varnish: trust its X-Forwarded-For (only from the internal networks).
    set_real_ip_from 10.0.0.0/8;
    set_real_ip_from 172.16.0.0/12;
    set_real_ip_from 192.168.0.0/16;
    real_ip_header X-Forwarded-For;
    real_ip_recursive on;

    geo $remote_addr $aisentinel_blocked {
        default 0;
        include /var/www/html/var/aisentinel/nginx-blocklist*.conf;
    }
    # Allowlist y reglas de ruta (1 = las direcciones de la allowlist no pasan por la regla, 2 = para todos).
    geo $remote_addr $aisentinel_allowed {
        default 0;
        include /var/www/html/var/aisentinel/nginx-allowlist*.conf;
    }
    map $uri $aisentinel_path_blocked {
        default 0;
        include /var/www/html/var/aisentinel/nginx-path-rules*.conf;
    }
    map "$aisentinel_allowed:$aisentinel_blocked:$aisentinel_path_blocked" $aisentinel_deny {
        default 0;
        "~^0:1:" 1;     # IP bloqueada, fuera de la allowlist
        "~^0:0:1$" 1;   # regla de ruta, fuera de la allowlist
        "~:2$" 1;       # regla de ruta que se aplica a todos
    }
    ```
   y en el `server`, antes de los `location`:
    ```nginx
    if ($aisentinel_deny) { return 403 "Blocked by AI Sentinel\n"; }
    ```
   (Solo con bloqueos de IP bastan `geo $aisentinel_blocked` e `if ($aisentinel_blocked)`.)
   El comodín `*` hace que nginx arranque aunque el fichero aún no exista. Un `return` con cuerpo no pasa por
   `error_page` (Magento lo redirigiría a PHP). **Sin `real_ip`, detrás de un proxy `$remote_addr` es el proxy** y no
   se bloquearía nada (o se bloquearía a todos).
3. **Recarga**: algo tiene que recargar nginx cuando cambie alguno de los ficheros y, si la configuración es
   válida, tocar `<fichero>.applied` de cada uno (así el módulo sabe que nginx lo cargó). Por ejemplo, un proceso
   junto a nginx:
    ```sh
    while sleep 2; do
      s=$(stat -c '%n %i %Y %s' /var/www/html/var/aisentinel/nginx-*.conf 2>/dev/null)
      [ "$s" != "$last" ] && nginx -t -q && nginx -s reload \
        && for f in /var/www/html/var/aisentinel/nginx-*.conf; do touch "$f.applied"; done && last=$s
    done
    ```
   o un `systemd.path` / `incron` que lance `nginx -t && systemctl reload nginx && touch <fichero>.applied`. Si la
   lista cambió y nginx no la recarga en _Espera máxima de la recarga_ (60 s), `block:check` lo marca como no listo
   y no se ofrecen bloqueos. En Docker, el proyecto de ejemplo usa un contenedor auxiliar con `pid: service:nginx`
   que envía `HUP` al proceso maestro.
4. **Varias máquinas**: el fichero debe estar en almacenamiento compartido (o sincronizarse) y cada nginx recargarlo;
   `.applied` lo toca cualquiera de ellas, así que vigilar todas.
5. **Caché delante de nginx** (Varnish, CDN): lo que sirve la caché no llega a nginx y no se bloquea. Para cortar
   también eso, usar el backend del borde (Fastly, Cloudflare) o una ACL en Varnish.

## Cloudflare: preparación

Bloquea IPs con una **lista de IPs de la cuenta** que una **regla WAF personalizada** de la zona usa para bloquear.
Solo IPs (las reglas WAF por user agent o ruta quedan para la guía de mitigación).

1. En Cloudflare, _Manage Account → Configurations → Lists_: crear una lista de tipo **IP** (por defecto
   `aisentinel_blocklist`).
2. En la zona, _Security → WAF → Custom rules_: regla con la expresión `ip.src in $aisentinel_blocklist` y la acción
   **Block**, activada. El módulo comprueba que existe una regla activa que usa la lista: sin ella, la lista no
   bloquearía nada y no se ofrecen bloqueos.
3. Token de API con permisos **Account → Account Filter Lists: Edit** y **Zone → Zone WAF: Read** (para la
   comprobación), limitado a esa cuenta y zona.
4. En _Bloqueo en Cloudflare_: ID de cuenta, ID de zona, token (se guarda cifrado) y nombre de la lista. Comprobar
   con `bin/magento magelion:aisentinel:block:check --backend=cloudflare`.

Las entradas llevan la marca `aisentinel:<id>` en el comentario; las demás de la lista nunca se tocan. Cloudflare
aplica los cambios de la lista de forma asíncrona: el módulo espera a que la operación termine antes de darla por
hecha.

Para la [allowlist](#allowlist), crear una segunda lista de IPs (por defecto `aisentinel_allowlist`) y añadir
`and not ip.src in $aisentinel_allowlist` a la regla de bloqueo (`block:check` y el doctor avisan si falta). Para
las [reglas de ruta](#reglas-de-ruta) el token necesita además **Zone → Zone WAF: Edit**: el módulo crea y actualiza
su propia regla personalizada (`ref` `aisentinel_path_rules`) y nunca toca las demás. Las reglas con expresión
regular usan el operador `matches`, que Cloudflare solo ofrece en planes de pago (Business y Enterprise; Pro con
límites), y su motor de expresiones no tiene lookarounds ni referencias hacia atrás (el módulo rechaza esas reglas
con Cloudflare).

## Allowlist

_AI Sentinel → Allowlist_: direcciones y rangos (hasta `/16` en IPv4 y `/32` en IPv6) que **nunca se bloquean**:
ERP, oficinas, pasarelas de pago, monitorización. Sustituye al antiguo ajuste _No bloquear nunca_: al actualizar
sus valores se pasan a la tabla, salvo los rangos más amplios que esos límites, que permanecen en el ajuste antiguo
(el módulo los sigue respetando, pero no se publican) hasta dividirlos en rangos más pequeños y añadirlos aquí.

- **Añadir**: desde el grid, desde la ficha de la alerta (_Allowlist_ en el panel de bloqueo: «Add 1.2.3.4 to the
  allowlist», con duración opcional), desde _Edge blocks_ (acción masiva _Unblock And Allowlist_) o con
  `bin/magento magelion:aisentinel:allowlist add <ip|cidr> --comment="ERP" [--days=30]`.
- **Al añadirla**: se quitan sus bloqueos activos (y los de las direcciones dentro del rango) en todos los backends,
  el módulo se niega a bloquearla (a mano, por CLI o automáticamente: la alerta dice _omitido, está en la
  allowlist_) y se **publica en el backend activo** para que el borde tampoco la bloquee nunca, ni con entradas
  añadidas por otras herramientas: ACL de Fastly `magelion_allowlist`, fichero `geo` de nginx
  `nginx-allowlist.conf` (`$aisentinel_allowed`), lista de IPs de Cloudflare `aisentinel_allowlist`. Con un backend
  sin soporte de allowlist (o con el bloqueo desactivado) solo la respeta el módulo: el panel lo indica.
- **La tabla manda**: el cron (cada 10 min) y _Check And Synchronize_ vuelven a publicar lo que falte, quitan lo que
  sobre con la marca `aisentinel-allow:<id>`, mueven las entradas cuando cambia el backend y eliminan las caducadas.
  Las entradas sin esa marca (añadidas a mano) nunca se tocan.
- **Cuidado**: una dirección de la allowlist no se bloquea nunca, aunque ataque. Añadir solo direcciones de
  confianza y, para casos temporales, ponerles duración.
- CLI: `bin/magento magelion:aisentinel:allowlist [list|add|remove|sync]`.

![Allowlist de AI Sentinel](../img/admin-allowlist.png)

*Allowlist: direcciones y rangos que nunca se bloquean, publicados en el backend activo.*

## Reglas de ruta

_AI Sentinel → Path Rules_ (activarlo en _Path Rules → Enabled_): bloquea peticiones por ruta de la URL **en el
backend de bloqueo**, antes de que lleguen a Magento. Uso típico: sondeos de `.env`, `.git`, copias de seguridad,
`wp-login.php`, `phpinfo.php`... que si no son 404 sin cachear que pasan por PHP (lo mismo que hacen a mano los VCL
de muchos proyectos).

| Campo | Significado |
| ----- | ----------- |
| Match | **Ruta exacta**, **Empieza por** (prefijo) o **Expresión regular** (PCRE; con Cloudflare, su sintaxis de Rust) |
| Path or pattern | Se compara con la ruta, sin query string (`/.env`, `/wp-`, `\.(sql\|bak\|tar\.gz)$`) |
| Except | Expresión regular opcional de rutas que la regla nunca bloquea (p. ej. `^/\.well-known/` para ficheros ocultos) |
| Blocks | **Everyone except the allowlist** (todos menos la allowlist, por defecto) o **Everyone** (todos) |
| Ignore case | Sí por defecto |
| Active | Solo se publican las reglas activas |

- **Se publican enteras** tras cada cambio (_Save And Publish_, acciones masivas, _Publish Now_, al guardar la
  configuración) y el cron cada 10 min si el backend difiere: Fastly escribe el snippet dinámico
  `magelion_path_rules`, nginx el fichero `map` `nginx-path-rules.conf` (`$aisentinel_path_blocked`), Cloudflare su
  regla WAF personalizada. Cada publicación lleva una huella (`aisentinel-hash`) y el panel muestra si el backend
  tiene la última. Al cambiar de backend, las reglas se quitan del anterior.
- **Salvaguardas**: se rechazan las reglas que bloquearían la tienda (home, checkout, cliente, carrito, REST y
  GraphQL, estáticos y media, la ruta del admin) y las expresiones no válidas o que el backend no puede aplicar.
- **Allowlist, por regla** (_Blocks_): **Everyone** (todos) para sondeos que nadie legítimo pide (`/.env`,
  copias), incluidas las direcciones de la allowlist; **Everyone except the allowlist** (todos menos la allowlist)
  para rutas que solo usan el ERP, las oficinas o la monitorización. Ejemplo: una integración de ERP que solo llama
  a `/rest/V1/erp-orders` desde su dirección: añadir la dirección del ERP a la allowlist y una regla _Starts with_
  `/rest/V1/erp-orders` para todos menos la allowlist; cualquier otro recibe un 403 en el borde. Los prefijos
  genéricos de la API (`/rest/`, `/rest/V1/`) los rechazan las salvaguardas: hay que ser concreto. Se pueden
  mezclar ambos tipos en el mismo conjunto.
- Requiere _Bloqueo en un clic = Sí_ y un backend con soporte (los tres incluidos). Estado en `block:check` y en el
  doctor (_Allowlist and path rules_).
- CLI:
    ```bash
    bin/magento magelion:aisentinel:path-rules list
    bin/magento magelion:aisentinel:path-rules add /.env --name="Ficheros de entorno" --everyone
    bin/magento magelion:aisentinel:path-rules add /rest/V1/erp-orders --name="Solo ERP"
    bin/magento magelion:aisentinel:path-rules add '\.(sql|bak|tar\.gz|zip)$' --type=regex --name="Copias"
    bin/magento magelion:aisentinel:path-rules add /wp- --name="WordPress" --except='^/wp-json/mi-modulo'
    bin/magento magelion:aisentinel:path-rules test /wp-login.php
    bin/magento magelion:aisentinel:path-rules [enable|disable|delete] <id>
    bin/magento magelion:aisentinel:path-rules publish
    ```

Reglas sugeridas para empezar (revisarlas antes contra las URLs reales de la tienda, con `path-rules test`):

| Nombre | Match | Patrón | Except |
| ------ | ----- | ------ | ------ |
| Ficheros ocultos | Expresión regular | `/\.(?!well-known/)` | — |
| Copias y volcados | Expresión regular | `\.(sql\|bak\|old\|orig\|swp\|tar\|tar\.gz\|tgz\|zip\|7z\|rar)$` | — |
| Sondeos de WordPress | Empieza por | `/wp-` | — |
| `phpinfo` y shells | Expresión regular | `/(phpinfo\|info\|test\|shell\|adminer)\.php$` | — |
| PHP fuera de Magento | Expresión regular | `\.php$` | `^/(index\|get\|static\|health_check)\.php$` |

La primera usa un lookahead (no vale en Cloudflare: usar _Empieza por_ `/.` con _Except_ `^/\.well-known/`). Revisar
bien la última: algunas extensiones y pasarelas de pago llaman a otros ficheros PHP.

![Reglas de ruta con allowlist por regla](../img/admin-path-rules.png)

*Reglas de ruta: la columna _Blocks_ muestra el ámbito de cada regla y el panel cuenta ambos tipos.*

![Ámbito Blocks en el formulario de la regla de ruta](../img/admin-path-rule-edit.png)

*Formulario de la regla de ruta: _Blocks_ permite elegir _Everyone except the allowlist_ o _Everyone_.*

## Bloqueo automático

Bloquea por sí solo en el backend de bloqueo activo, segundos después de llegar la alerta. Una **IP** se bloquea automáticamente solo si se
cumple **todo** esto:

1. La alerta está abierta.
2. Las reglas califican la IP con el nivel mínimo o más (crítico por defecto).
3. El último análisis de IA oficial y válido dice `malicious` con al menos la confianza mínima (0,9). Sin IA, o si
   falla, no se bloquea nada automáticamente. Opcionalmente se exige además que recomiende `block`.
4. Su tráfico no dice ser un buscador o un bot de previsualización.
5. **Una verificación independiente lo confirma** (ver abajo). Toda la evidencia del webhook la escribe quien conoce
   su secreto, así que por sí sola nunca basta para actuar: una alerta de una fuente sin ningún verificador activado
   (New Relic, Loki o Elasticsearch, según la fuente) se notifica, pero no se bloquea automáticamente.
6. El circuit breaker no ha saltado (bloqueos automáticos por hora, IPs y reglas juntos).
7. Pasan las salvaguardas del bloqueo en un clic. Los pedidos recientes nunca se confirman automáticamente.

Siempre se bloquea **solo la dirección** (`/32` o `/128`): si la IA propone toda la red `/64`, queda como sugerencia
para una persona, porque un rango arrastra a otros hosts cuyos pedidos y allowlists no se pueden comprobar.

Además, opcionalmente:

- **Rutas** (activado por defecto; solo con un backend que admita reglas, como Fastly): las rutas que las reglas de evidencia dura atribuyen a una IP que cumple lo
  anterior van al diccionario, hasta 5 por alerta. Frenan el mismo sondeo desde cualquier otra IP. Solo cuenta una
  ruta si el patrón de la regla coincide **en la ruta misma**, no solo en la query string: `/.env` sí;
  `/women/dresses.html?page_id=1` no, porque bloquearía una página real de la tienda.
- **User agents** (desactivado por defecto): solo si la IA elige expresamente bloquear el user agent de una IP que
  cumple lo anterior (verificación incluida), con veredicto `malicious` o `suspicious`, la confianza mínima y la
  alerta en el nivel mínimo. Se bloquea **solo el nombre del bot**, y solo si lo tiene: nunca un user agent exacto,
  un navegador, un buscador ni el nombre de una librería HTTP (`python-requests`, `guzzlehttp`, `okhttp`...), que
  pueden usar integraciones legítimas. Lo demás queda para una persona. Útil para crawlers agresivos que rotan IPs,
  junto con un _contexto de negocio_ que lo indique.

Las huellas TLS y el user agent vacío nunca se bloquean automáticamente. En resumen: **sin certeza, no se bloquea;
se avisa**, y la persona decide con el botón del admin o siguiendo la guía de mitigación.

- **Dry-run primero** (por defecto): registra lo que se habría bloqueado (estado _Simulado_ en _Bloqueos en el
  borde_) sin tocar el backend, incluso con el bloqueo en un clic desactivado.
- **Duración según reincidencia**: 24 h, 7 días y 30 días (configurable).
- **Cada decisión queda registrada** en el sujeto o en la alerta (bloqueado, simulado, ya bloqueado o no bloqueado,
  con el motivo), en la ficha y en la auditoría.
- **Todo bloqueo real se avisa por email**, aunque la alerta ya se hubiera avisado. Mantener las notificaciones
  activadas.

![Sujetos y bloqueo automático en la ficha de la alerta](../img/admin-alert-detail.png)

*Sujetos y decisión de bloqueo automático en la ficha: bloqueo en nginx activo hasta la fecha de caducidad.*

![Bloqueos en el borde](../img/admin-edge-blocks.png)

*Bloqueos en el borde: historial de bloqueos reales y simulados, con origen, caducidad y alerta asociada.*

![Registro de auditoría](../img/admin-audit.png)

*Registro de auditoría: apertura de la alerta, severidad y análisis con IA, bloqueo automático y notificación.*

### Verificación en New Relic

Antes de bloquear automáticamente una IP de una alerta de New Relic, consulta NerdGraph con una NRQL que devuelva un
número (por defecto `SELECT count(*) FROM Log WHERE client_ip = {ip} SINCE 30 minutes ago`, con `{ip}` sustituido por
la dirección validada entre comillas). Si New Relic no confirma el mínimo de peticiones, el bloqueo queda para una
persona: protege frente a un webhook falsificado si se filtrara el secreto. **Falla cerrado**, así que un error o un
timeout también lo deja para una persona. Necesita el ID de cuenta, la región y una clave de usuario (NRAK) de solo
lectura. No interviene en las alertas de otras fuentes: para ellas están las verificaciones en Loki y en
Elasticsearch / OpenSearch (abajo); una fuente sin ningún verificador activo no se bloquea automáticamente (ver
[DESARROLLO.md](DESARROLLO.md#añadir-un-verificador-del-bloqueo-automático)).

### Verificación en Loki

Para las alertas de las fuentes elegidas (por defecto `grafana` y `generic`), antes de bloquear automáticamente una
IP cuenta sus peticiones en Grafana Loki con una consulta LogQL instantánea (`GET /loki/api/v1/query`) que debe
devolver un número; si devuelve varias series se suman. Por defecto
`sum(count_over_time({job="nginx"} | json client_ip | client_ip="{ip}" [15m]))`: `{ip}` se sustituye por la
dirección validada (IPv4 o IPv6 canónica) y escapada para un string LogQL, así que debe ir **entre comillas dobles**.
Adaptar el selector de streams y el campo a los logs reales (p. ej. `| logfmt`, `| pattern`, otro `job`). Si Loki
muestra menos del mínimo de peticiones (20 por defecto), el bloqueo queda para una persona. **Falla cerrado**: un
error, un timeout (10 s) o una consulta que no devuelve un número (p. ej. una consulta de logs sin
`count_over_time`) también lo dejan para una persona, con el motivo en la ficha.

- **URL**: base de Loki (`http://loki:3100`), http o https, sin credenciales en la URL. No se siguen redirecciones.
- **Tenant**: cabecera `X-Scope-OrgID`, solo para Loki multi-tenant.
- **Autenticación**: ninguna, básica (usuario y contraseña, p. ej. Grafana Cloud: ID de usuario + token) o token
  Bearer. Las credenciales se guardan cifradas; usar unas de solo lectura.
- **El campo de IP del log debe ser la IP real del cliente**: detrás de un proxy, con `real_ip` en nginx (ver
  [nginx: preparación](#nginx-preparación)) y `$remote_addr` en el log, o el campo que ponga la CDN.

### Verificación en Elasticsearch / OpenSearch

Para las alertas de las fuentes elegidas (por defecto `kibana` y `generic`), cuenta con `POST /<índice>/_count` los
documentos del patrón de índice (por defecto `logs-*`) cuyo campo de IP (por defecto `client.ip`) es la dirección y
cuyo campo de fecha (por defecto `@timestamp`) está en los últimos minutos (por defecto 15):

    {"query": {"bool": {"filter": [
        {"term": {"client.ip": "<ip>"}},
        {"range": {"@timestamp": {"gte": "now-15m"}}}
    ]}}}

Funciona con Elasticsearch 7, 8 y 9 y con OpenSearch. El campo de IP debe ser de tipo `ip` (recomendado: admite
IPv6 en cualquier notación) o `keyword`, **no** `text`. Con menos del mínimo de peticiones (20), o si la consulta
falla (índice concreto inexistente, shards fallidos, credenciales, TLS, timeout), el bloqueo queda para una persona.

- **Autenticación**: ninguna, API key (la forma codificada, enviada como `Authorization: ApiKey …`) o básica.
  Crear una API key o un usuario con privilegio `read` solo sobre el patrón de índice.
- **Verificar el certificado TLS**: activado por defecto; desactivarlo solo con certificados autofirmados en una
  red de confianza.
- El patrón admite índices, data streams, alias, comodines, listas separadas por comas y exclusiones (`-viejo-*`);
  no admite `/`, `?`, `#` ni `..`.

Si varias verificaciones aplican a la misma alerta (p. ej. Loki y Elasticsearch para `generic`), **todas** tienen
que confirmar.

### Procesado inmediato

Con _Procesar cada alerta nada más recibirla_ (activado por defecto), el webhook responde a la fuente y procesa la
alerta en la misma petición (`fastcgi_finish_request`, PHP-FPM): la fuente recibe el 202 en milisegundos y el
seguimiento completo (reglas, IA, bloqueo y email) termina en pocos segundos. Sin PHP-FPM, o con la opción
desactivada, la procesa el consumidor de la cola cuando lo lanza el cron. Cada alerta en línea retiene un worker de
PHP-FPM hasta dos minutos, así que por encima del _Máximo de alertas procesadas en línea a la vez_ (4) el resto
espera a la cola. La cola y el cron de rescate siguen como red de seguridad, y la reserva atómica del evento evita
procesarlo dos veces.

### Desactivar el módulo con bloqueos activos

Con el módulo desactivado no se ejecuta nada: ni el webhook, ni los crons, ni la caducidad ni la conciliación de
bloqueos. **Los bloqueos que hubiera en el backend (Fastly, fichero de nginx, lista de Cloudflare) se quedan como
están**, aunque pase su fecha de caducidad. Antes de
desactivarlo, o si se desactivó con prisa durante un incidente, revisarlos y retirarlos a mano:

1. Con el módulo aún activo: _MageLion → AI Sentinel → Bloqueos en el borde_, filtrar por estado _Activo_, seleccionar
   todos y usar la acción masiva _Desbloquear_; o por CLI, `bin/magento magelion:aisentinel:block --unblock=<id>`
   para cada uno.
2. Con el módulo ya desactivado, a mano: en Fastly, en la ACL `magelion_blocklist` y el diccionario
   `magelion_block_rules`; en nginx, en el fichero de bloqueos; en Cloudflare, en la lista de IPs. Borrar las
   entradas cuyo comentario o valor lleva `aisentinel:` (son las únicas que escribe el módulo; las demás son de
   otros). En Fastly, añadir o quitar entradas no crea versión del servicio; en nginx, recargarlo después.
3. Al reactivar el módulo, la conciliación (cada hora) cierra en su registro los bloqueos cuya entrada ya no exista, y
   la caducidad retira las que sigan allí con la fecha pasada.

## Pruebas en local

1. Capturar un envío real con un inspector de peticiones (p. ej. webhook.site) y un **secreto desechable**: esos
   servicios guardan las cabeceras y cualquiera con la URL puede verlas. Quitar el destino después.
2. Reproducir el cuerpo contra local con curl, con el secreto configurado en local:
    ```bash
    curl -i -X POST 'https://<dominio local>/aisentinel/webhook/receive/source/newrelic' \
      -H 'Content-Type: application/json' -H 'X-AiSentinel-Token: <secreto local>' \
      --data-binary @payload.json
    ```
3. O, sin HTTP ni cola, reproducir ficheros directamente (funciona con el módulo desactivado; en ese caso analiza
   pero no envía emails ni llama a la IA). Desde la raíz de Magento, asignar a `MODULE_DIR` la ruta real al módulo:
    ```bash
    bin/magento magelion:aisentinel:replay --sync "$MODULE_DIR"/Test/Fixture/newrelic/*.json
    ```

Las fixtures de `Test/Fixture/newrelic/` usan IPs de documentación (RFC 5737 / RFC 3849) y cubren:

- apertura, cierre y cierre sin apertura (con IPv6 y un valor inválido);
- una plantilla antigua de email;
- un payload sin `state` (rechazado);
- la plantilla por defecto de New Relic;
- una notificación de prueba con enriquecimientos vacíos;
- un issue real con enriquecimientos.

Las fixtures de `Test/Fixture/grafana/` y `Test/Fixture/kibana/` cubren los formatos nativos (apertura, cierre,
varias alertas, grupo truncado y payload inválido) y se reproducen con `--source=grafana` / `--source=kibana`.

Para probar Fastly, Cloudflare, NerdGraph o el proveedor de IA sin servicios reales, ver _Dobles de prueba_ en
[DESARROLLO.md](DESARROLLO.md#pruebas).

## Validación en un entorno real

Lo que depende de servicios externos se valida en un entorno de staging antes de producción:

- [ ] **Webhook real**: llegan apertura y cierre, `403` sin secreto, y la IP remitente que ve Magento. El borde no
      corta el webhook.
- [ ] **Enriquecimientos**: llegan como filas con datos en un issue real, y las reglas encuentran evidencia.
- [ ] **Emails**: llegan por el transporte real, con el enlace a la ficha del admin.
- [ ] **IA**: hay salida de red hacia el proveedor, se valida la privacidad del envío de prefijos de red y se ajusta
      el contexto de negocio.
- [ ] **Fastly**: los snippets compilan (`tls.client.ja4`, declaraciones locales), `block:check` da «ready» y se
      prueba bloquear y desbloquear con IPs de documentación (`192.0.2.x`) y un bot inventado, comprobando el 403 con
      `curl -A`. También la caducidad y la conciliación.
- [ ] **nginx**: `block:check` da «ready» (fichero escribible y recarga confirmada); un bloqueo con una IP de
      documentación devuelve 403 en una URL no cacheada (con `X-Forwarded-For` si hay proxy) y el resto sigue en 200;
      `real_ip` toma la IP real (campo `client_ip` del log).
- [ ] **Cloudflare**: la regla WAF usa la lista, `block:check --backend=cloudflare` da «ready» y se prueba bloquear y
      desbloquear con una IP de documentación.
- [ ] **Procesado inmediato**: funciona detrás de la CDN o el balanceador; se mide con `curl -w "%{time_total}"`.
- [ ] **Bloqueo automático**: días en dry-run revisando lo «Simulado»; después, una prueba real con una alerta
      reproducida con IPs de documentación.
- [ ] **Verificación** (New Relic, Loki o Elasticsearch): la consulta devuelve un número con los campos reales de los
      logs, y un webhook falsificado con una IP sin tráfico no se bloquea.
- [ ] **Allowlists**: completar las de Fastly y del módulo con las integraciones legítimas que aparezcan en las
      alertas (p. ej. llamadas REST sin user agent de un ERP).

**Otros documentos:**

- [Inicio](README.md)
- [Desarrollo](DESARROLLO.md)
- [Ejemplos de alertas](EJEMPLOS_ALERTAS.md)
