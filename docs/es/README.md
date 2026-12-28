<!--
Copyright (c) 2026-present Rubén García Rodela
Licensed under the Open Software License version 3.0
SPDX-License-Identifier: OSL-3.0
-->

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../header-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="../header-light.svg">
  <img src="../header-light.svg" alt="MageLion AiSentinel" width="415">
</picture>

**Idiomas:** [English](../../README.md) | Español

Módulo de seguridad para Magento / Adobe Commerce que recibe las alertas de tráfico anómalo de una herramienta de
monitorización (New Relic, Grafana, Kibana o cualquier otra que envíe un webhook JSON), las guarda, las analiza con
reglas y, opcionalmente, con IA, avisa por email y ayuda a mitigarlas: explica cómo hacerlo en la plataforma del
proyecto, permite bloquear en un clic (Fastly, Cloudflare o nginx) y puede bloquear automáticamente los ataques
críticos.

Es un módulo **genérico e independiente**: no depende de ningún otro módulo funcional (la capa de proveedor de IA
es propia) ni contiene lógica de un proyecto concreto. Lo específico de cada proyecto (reglas, fuentes,
verificadores, plataformas...) se añade desde un módulo de extensión, sin tocar este.

**Índice:**
- [Funcionamiento](#funcionamiento)
- [Qué hace cada parte](#qué-hace-cada-parte)
- [Admin, CLI y crons](#admin-cli-y-crons)
- [Estructura del módulo](#estructura-del-módulo)
- [Dependencias](#dependencias)
- [Instalación y configuración](INSTALACION.md)
- [Desarrollo](DESARROLLO.md)

## Funcionamiento

```text
Fuente (New Relic, Grafana, Kibana...) ───POST──▶ /aisentinel/webhook/receive/source/<código>
   ├─ ¿módulo y fuente activos? ¿secreto correcto? ¿IP remitente permitida?     → si no, 403 (no se guarda nada)
   ├─ ¿tamaño? ¿objeto JSON? ¿ritmo por minuto?                                → 413 / 400 / 429
   └─ guarda el cuerpo en bruto y responde 202 en milisegundos
                                   │
      procesado inmediato tras responder (PHP-FPM) · cola de mensajes · cron de rescate
                                   ▼
   EventProcessor: reclama el evento → la fuente lo normaliza → AlertRecorder (una alerta por issue de la fuente)
                                   ▼
   AlertFollowUp:  AlertAnalyzer  → nivel de severidad por reglas (alerta y cada sujeto: IP, user agent, huella)
                   AiAnalyzer     → veredicto del LLM por sujeto (opcional)
                   AutoBlocker    → bloqueo automático de ataques críticos en el backend activo (opcional)
                   AlertNotifier  → email en el momento, resumen diario o nada, según el nivel
```

Principios que sigue todo el módulo:
- **Primero se guarda, luego se procesa.** El webhook responde sin llamar a nada externo; el análisis, la IA y
  los bloqueos llegan después. Si algo falla, el cuerpo original sigue guardado y se reintenta.
- **El payload no es de fiar.** URLs, user agents y títulos los elige quien envía el tráfico: se validan, se
  acotan, se muestran siempre escapados y nunca se insertan en configuración sin comprobar sus caracteres.
- **Idempotente.** Un reenvío idéntico no se guarda dos veces, cada paso reclama su trabajo de forma atómica y la
  apertura y el cierre de un mismo issue actualizan la misma alerta.
- **Las acciones solo con alertas abiertas.** Una alerta cerrada, incluso si llega sin apertura, solo se notifica.
- **La IA nunca decide sola los valores.** No puede nombrar IPs (ve referencias `s1`, `s2`...), su respuesta se
  valida en PHP y los valores de cualquier bloqueo (IP, CIDR, patrones) los calcula el código.
- **Sin certeza, no se bloquea.** El bloqueo automático exige, además del veredicto de la IA, una verificación
  independiente del webhook (cuya evidencia escribe quien conoce su secreto) y solo actúa sobre lo inequívoco: una
  dirección concreta, rutas que la regla reconoce, nombres de bot. Todo lo demás se notifica y lo decide una persona.

## Qué hace cada parte

| Parte | Qué hace | Por defecto |
|---|---|---|
| **Ingesta** | Webhook autenticado por fuente (secreto en cabecera, IPs remitentes opcionales, tamaño y ritmo máximos), guardado en bruto, deduplicación, cola y normalización. Fuentes incluidas: New Relic, Grafana, Kibana y un JSON genérico | Desactivado |
| **Reglas y niveles** | Nivel base según la prioridad de la fuente (o un ajuste por condición) y reglas deterministas que lo suben: ficheros de secretos, webshells, rastreo de otras plataformas, user agents de librería o vacíos, exceso de 404. Niveles: info, bajo, medio, alto, crítico | Activo con el módulo |
| **Notificaciones** | Email en el momento, resumen diario o solo registro, configurable por nivel. Una alerta se avisa una vez por nivel; se vuelve a avisar si sube de nivel o aparecen IPs nuevas | Desactivado |
| **Análisis con IA** | Un LLM (OpenAI-compatible o Anthropic) da un veredicto por sujeto con confianza, motivos, acción recomendada y tipo de mitigación. Presupuesto por hora, enmascarado de IPs y comparación de modelos | Desactivado |
| **Guía de mitigación** | Instrucciones paso a paso por plataforma (Fastly, Cloudflare, nginx, Apache, Varnish, AWS WAF u otra) para bloquear la IP, el user agent o las rutas, o limitar el ritmo, en la ficha y en el email | Activa (Fastly) |
| **Bloqueo en un clic** | Bloquea una IP o, en Fastly, una regla (nombre de bot, user agent, huella TLS o ruta), con duración, desbloqueo, caducidad, conciliación y salvaguardas. Backends: Fastly (Edge ACL y Dictionary), Cloudflare (lista de IPs + regla WAF) y nginx (fichero `geo`); otros, desde un módulo de extensión | Desactivado |
| **Bloqueo automático** | Bloquea solo, en segundos, las IPs críticas que la IA califica de maliciosas y una verificación independiente (New Relic, Loki o Elasticsearch) confirma, y, opcionalmente, las rutas que sondearon y los nombres de bot que la IA elige. Dry-run, circuit breaker, duración por reincidencia y email obligatorio | Desactivado (dry-run) |
| **Auditoría** | Registro de solo inserción de todo lo que hace el módulo: alertas, cambios de nivel, emails, análisis, bloqueos | Siempre |

El detalle de cada parte y su configuración está en [docs/INSTALACION.md](INSTALACION.md).

## Admin, CLI y crons

**Admin** (*MageLion → AI Sentinel*), con permisos ACL separados para cada página y para bloquear:
- **Alertas**: rejilla con nivel, veredicto de la IA y estado. La ficha muestra los datos normalizados, los
  sujetos con su nivel y la decisión automática, los hallazgos de las reglas, los análisis de IA (comparativa por
  modelo), la guía de mitigación con los botones de bloqueo, el contexto y cada envío en bruto.
- **Eventos recibidos**, **Bloqueos en el borde** (historial, desbloqueo, desbloqueo con alta en la allowlist y
  comprobación del backend) y **Auditoría**.
- **Allowlist** (direcciones que nunca se bloquean, publicadas en el backend) y **Path Rules** (bloqueo por ruta de
  la URL en el backend: `.env`, copias, sondeos de WordPress...). Ver [Allowlist](INSTALACION.md#allowlist) y
  [Reglas de ruta](INSTALACION.md#reglas-de-ruta).
- **Configuración**: *Tiendas → Configuración → MAGELION EXTENSIONS → AI Sentinel* (solo ámbito global).

![Rejilla de alertas de AI Sentinel](../img/admin-alerts.png)

*Rejilla de alertas (`MageLion → AI Sentinel → Alertas`), capturada en local con IPs de documentación.*

**CLI**:

| Comando | Uso |
|---|---|
| `magelion:aisentinel:replay [--source=newrelic] [--sync] <ficheros...>` | Ingiere payloads guardados como si los hubiera enviado la fuente (pruebas) |
| `magelion:aisentinel:analyze [--all] [ids...]` | Recalcula los niveles con las reglas actuales (nunca envía emails) |
| `magelion:aisentinel:ai-analyze <ids...> [--model=...] [--ignore-budget] [--details] [--show-prompt]` | Análisis de IA ahora, comparación de modelos o ver el prompt exacto |
| `magelion:aisentinel:doctor [--format=json] [--offline]` | Comprueba, solo leyendo, el entorno: plataforma, fuentes, IA, plataforma de borde y backend de bloqueo, bloqueo automático, allowlist y reglas de ruta, cron y email (código de salida distinto de cero si algo falla) |
| `magelion:aisentinel:block:check [--backend=<código>]` | Comprueba, solo leyendo, que el backend de bloqueo está listo (`fastly:check`, solo Fastly, se mantiene) |
| `magelion:aisentinel:block <ip> \| --rule=<tipo>:<valor> \| --unblock=<id>` | Bloquea o desbloquea en el backend activo con las mismas comprobaciones que el admin |
| `magelion:aisentinel:allowlist [list\|add\|remove\|sync] [<ip\|cidr\|id>] [--comment=...] [--days=N]` | Gestiona la allowlist y la sincroniza con el backend |
| `magelion:aisentinel:path-rules [list\|add\|delete\|enable\|disable\|publish\|test] [...]` | Gestiona, publica y prueba las reglas de ruta |

**Crons** (grupo `default`): `magelion_aisentinel_process_pending` (cada 5 min, rescate de eventos y seguimientos),
`magelion_aisentinel_send_digest` (resumen, según configuración), `magelion_aisentinel_expire_blocks` (cada 5 min),
`magelion_aisentinel_reconcile_blocks` (cada hora), `magelion_aisentinel_sync_allowlist` y
`magelion_aisentinel_publish_path_rules` (cada 10 min, solo si el backend difiere) y `magelion_aisentinel_cleanup`
(diario, retención).

**Cola**: `magelion.aisentinel.event.process` (conexión `db`). **Log**: `var/log/aisentinel.log`.

## Estructura del módulo

<pre>
MageLion_AiSentinel/
├── Api (puntos de extensión)
│   ├── Data
│   │   ├── NormalizedAlertInterface.php (Vista de un aviso independiente de la fuente)
│   │   └── SubjectInterface.php (IP, huella JA3/JA4 o user agent de una alerta)
│   ├── AutoBlockVerifierInterface.php (Comprobación extra antes de un bloqueo automático)
│   ├── BlockBackendInterface.php (Dónde se ejecutan los bloqueos: Fastly, nginx, Cloudflare...)
│   ├── EvidenceExtractorInterface.php (Contexto de una fuente → evidencia para las reglas)
│   ├── InboundSourceInterface.php (Adaptador de una herramienta de monitorización)
│   ├── LlmProviderInterface.php (Proveedor de IA con salida estructurada)
│   ├── MitigationPlaybookInterface.php (Instrucciones de mitigación de una plataforma)
│   └── RuleInterface.php (Regla determinista de análisis)
├── Block/Email/Notification.php (Cuerpo de los emails de alerta y resumen)
├── Console/Command (replay, analyze, ai-analyze, doctor, block:check, fastly:check, block)
├── Controller
│   ├── Adminhtml (Alert, Event, Audit, Block: rejillas, ficha, bloquear, desbloquear, comprobar el backend)
│   └── Webhook/Receive.php (Endpoint de las fuentes)
├── Cron (ProcessPendingEvents, SendDigest, ExpireBlocks, ReconcileBlocks, Cleanup)
├── docs
│   ├── es (traducción al español: README, INSTALACION, DESARROLLO, FUENTES_GRAFANA_KIBANA, EJEMPLOS_ALERTAS)
│   ├── fastly (Snippets VCL de bloqueo por IP y por reglas)
│   ├── img (capturas de pantalla)
│   ├── ALERT_EXAMPLES.md
│   ├── DEVELOPMENT.md
│   ├── GRAFANA_KIBANA_SOURCES.md
│   └── INSTALLATION.md
├── Helper/Config.php (Toda la configuración)
├── Model
│   ├── Ai (AiAnalyzer, PromptBuilder, VerdictValidator, IpMasker, AiResultPresenter)
│   ├── Analysis (AlertAnalyzer, BaseLevelResolver, Evidence, Finding, RulePool, Severity, Rule/*)
│   ├── Audit/AuditLogger.php
│   ├── AutoBlock (AutoBlocker, RuleAutoBlocker, AutoBlockPolicy, AutoBlockStatus)
│   ├── Doctor (CheckPool, CheckResult, Check/*: informe del entorno del comando doctor)
│   ├── Cloudflare (CloudflareClient: listas de IPs, operaciones asíncronas y reglas WAF)
│   ├── Fastly (FastlyClient: API mínima de ACLs y diccionarios; Preflight: ¿bloquearía de verdad?)
│   ├── Ingestion/EventIngestor.php (Guardado en bruto, deduplicación, ritmo, cola)
│   ├── Llm (LlmRequest, LlmResponse, ProviderPool, Http/OpenAiCompatible, Http/Anthropic)
│   ├── Mitigation (BlockManager, BlockSafeguards, BlockRule, MitigationAdvisor, Playbook/*)
│   │   └── Backend (BlockBackendPool, FastlyBackend, NginxBackend, CloudflareBackend, CheckResult, CheckCache)
│   ├── Notification (AlertNotifier: decide; Mailer: envía; NotificationKind)
│   ├── Processing (EventProcessor, AlertRecorder, AlertFollowUp, ImmediateProcessor, Outcome)
│   ├── Source
│   │   ├── NewRelic (Source, EvidenceExtractor, NerdGraphVerifier)
│   │   ├── Grafana/Source.php, Kibana/Source.php (Formatos nativos)
│   │   └── Pool.php (Fuentes registradas; la genérica es un virtualType del lector de New Relic)
│   ├── Storage (EventStorage, AlertStorage, AiAnalysisStorage, MitigationStorage)
│   └── Verifier (AbstractLogVerifier, Loki\LokiVerifier, Elasticsearch\ElasticsearchVerifier)
├── Test/Fixture (newrelic, grafana, kibana: payloads de ejemplo con IPs de documentación)
├── Ui/Component/Listing/Column (Opciones y acciones de las rejillas)
├── ViewModel/AlertDetails.php (Ficha de la alerta)
└── view/adminhtml (layouts, rejillas, ficha y plantillas de email)
</pre>

Tablas: `magelion_aisentinel_event` (envíos en bruto), `magelion_aisentinel_alert`, `magelion_aisentinel_alert_subject`,
`magelion_aisentinel_ai_analysis`, `magelion_aisentinel_mitigation` (bloqueos) y `magelion_aisentinel_audit`.

## Dependencias

- **Magento**: `Magento_Backend`, `Magento_Config`, `Magento_Cron`, `Magento_Email`, `Magento_MessageQueue`,
  `Magento_Store` y `Magento_Ui`, además de `guzzlehttp/guzzle`.
- **Opcionales, sin dependencia de código**:
  - un **proveedor de LLM** (API OpenAI-compatible o Anthropic) para el análisis con IA;
  - un **backend de bloqueo** para el bloqueo en un clic y el automático: **Fastly** (las credenciales pueden leerse
    de `Fastly_Cdn`, si está instalado, o configurarse aparte), **Cloudflare** (token de API) o **nginx** (fichero
    `geo` y un proceso que lo recargue);
  - un **verificador** antes de un bloqueo automático: **New Relic** (clave de usuario), **Loki** o
    **Elasticsearch / OpenSearch** (credenciales de solo lectura).

### Instalación, configuración y desarrollo

- [Instalación y configuración](INSTALACION.md): activar cada parte, configurar las fuentes, los backends de bloqueo y la IA,
  probar en local y validar en un entorno real.
- [Desarrollo](DESARROLLO.md): arquitectura, modelo de datos y cómo extender el módulo (fuentes, reglas,
  proveedores de IA, plataformas de mitigación, backends de bloqueo, verificadores).
- [Ejemplos de alertas](EJEMPLOS_ALERTAS.md): alertas genéricas para New Relic, Grafana y Kibana (avalanchas de
  peticiones, sondeo de `.env`, exploits, escáneres, fuerza bruta, card testing...).
- [Changelog](../../CHANGELOG.md): cambios de cada versión (en inglés).
