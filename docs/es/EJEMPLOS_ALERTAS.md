<!--
Copyright (c) 2026-present Rubén García Rodela
Licensed under the Open Software License version 3.0
SPDX-License-Identifier: OSL-3.0
-->

# Ejemplos de alertas

**Idiomas:** [English](../ALERT_EXAMPLES.md) | Español

Alertas genéricas que tienen sentido en casi cualquier tienda Magento / Adobe Commerce, escritas para **New Relic**
(NRQL), **Grafana** (Loki / LogQL) y **Kibana** (regla de consulta de Elasticsearch). Son un punto de partida:
adaptar los nombres de campos a los logs del proyecto y ajustar los umbrales con unos días de tráfico real.

**Índice:**

- [Cómo escribir alertas para AiSentinel](#cómo-escribir-alertas-para-aisentinel)
- [Nombres de campos](#nombres-de-campos)
- [Resumen](#resumen)
- [1. Avalancha de peticiones desde una IP (DDoS de capa 7)](#1-avalancha-de-peticiones-desde-una-ip-ddos-de-capa-7)
- [2. Sondeo de secretos y ficheros de configuración](#2-sondeo-de-secretos-y-ficheros-de-configuración)
- [3. Escaneo de otras plataformas y herramientas de administración](#3-escaneo-de-otras-plataformas-y-herramientas-de-administración)
- [4. Patrones de exploits en la URL](#4-patrones-de-exploits-en-la-url)
- [5. User agents de escáneres conocidos](#5-user-agents-de-escáneres-conocidos)
- [6. Proporción alta de 404 desde una IP](#6-proporción-alta-de-404-desde-una-ip)
- [7. Fuerza bruta en el login y credential stuffing](#7-fuerza-bruta-en-el-login-y-credential-stuffing)
- [8. Card testing en el checkout](#8-card-testing-en-el-checkout)
- [9. Scraping del catálogo por REST / GraphQL](#9-scraping-del-catálogo-por-rest--graphql)
- [Contexto de negocio](#contexto-de-negocio)
- [Probar las alertas](#probar-las-alertas)

---

## Cómo escribir alertas para AiSentinel

El módulo solo puede juzgar lo que trae la alerta. Una alerta que dice «la IP x hizo 200 peticiones» sin decir
_qué_ pidió se califica como «sospechosa» como mucho y nunca se bloquea automáticamente. Por tanto:

- **Una alerta por IP.** Agrupar la consulta por la IP del cliente (New Relic `FACET client_ip`; Grafana `sum by (client_ip,
  ...)` y una política de notificación agrupada por `alertname` y `client_ip`; Kibana _Group by_ top `client.ip`). Una
  alerta que mezcla muchas IPs es más difícil de analizar y de cerrar.
- **Llevar la evidencia.** Además de la IP, incluir las URLs (sin la query string cuando es aleatoria), el estado
  HTTP y el user agent: en New Relic con los enriquecimientos `ipProfile` / `ipTopUrls`, en Grafana como etiquetas
  de la serie (`uri`, `status`, `user_agent`), en Kibana con los documentos de `context.hits`. Las reglas
  (`UrlPatternRule`, `UserAgentRule`, `ErrorRatioRule`) y la IA trabajan sobre eso.
- **Fijar la prioridad** (prioridad de New Relic, etiqueta `priority` de Grafana, tag de la regla de Kibana): es el
  nivel base de la alerta, y el bloqueo automático exige una severidad mínima.
- **Limitar la cardinalidad.** Las alertas de avalancha pueden producir miles de URLs distintas: quedarse con las
  principales de cada IP (p. ej. `topk` en LogQL, `LIMIT` en NRQL) y quitar las query strings que rompen la caché, o
  la notificación se trunca.
- **Decidir qué alertas pueden bloquear.** La evidencia de un ataque (sondeos, patrones de exploits, escáneres) es
  buena candidata al bloqueo automático. El volumen, la proporción de 404 o el scraping por sí solos también pueden
  ser legítimos: notificar, revisar y dejar que bloqueen solo cuando el contexto de negocio diga que ese tráfico
  nunca es legítimo.

## Nombres de campos

Los ejemplos usan estos nombres; sustituirlos por los del proyecto.

| Dato          | New Relic (`Log`, logs de CDN) | Loki (log JSON de nginx) | Elasticsearch (ECS)          |
| ------------- | ------------------------------ | ------------------------ | ---------------------------- |
| IP de cliente | `client_ip`                    | `client_ip`              | `client.ip`                  |
| URL           | `url`                          | `uri`                    | `url.original`               |
| Método        | `request`                      | `method`                 | `http.request.method`        |
| Estado HTTP   | `status`                       | `status`                 | `http.response.status_code`  |
| User agent    | `request_user_agent`           | `user_agent`             | `user_agent.original`        |

Los ejemplos de LogQL suponen un stream como `{job="nginx"}` con un objeto JSON por línea, parseado con
`| json client_ip, method, uri, status, user_agent`. En LogQL, las expresiones regulares sobre etiquetas (`=~`)
deben coincidir con el valor completo, de ahí el `.*` en ambos extremos.

## Resumen

| #   | Alerta                                   | Prioridad | Ventana | Umbral (por IP)                  | Bloqueo automático            |
| --- | ---------------------------------------- | --------- | ------- | -------------------------------- | ----------------------------- |
| 1   | Avalancha de peticiones (DDoS de capa 7) | HIGH      | 1 min   | > 100–600 peticiones             | Solo con contexto de negocio  |
| 2   | Sondeo de secretos / configuración       | CRITICAL  | 5 min   | ≥ 1 petición                     | Sí                            |
| 3   | Otras plataformas / herramientas admin   | HIGH      | 5 min   | ≥ 3 peticiones                   | Sí                            |
| 4   | Patrones de exploits                     | CRITICAL  | 5 min   | ≥ 1 petición                     | Sí                            |
| 5   | User agents de escáneres                 | HIGH      | 5 min   | ≥ 1 petición                     | Sí (la IP)                    |
| 6   | Proporción alta de 404                   | MEDIUM    | 10 min  | > 50 peticiones y > 60 % de 404  | No (crawlers)                 |
| 7   | Fuerza bruta en el login                 | HIGH      | 5 min   | > 20 POST de login               | Con revisión                  |
| 8   | Card testing                             | CRITICAL  | 10 min  | > 5 intentos de pago             | Con revisión                  |
| 9   | Scraping por REST / GraphQL              | MEDIUM    | 5 min   | > 300 peticiones a la API        | No                            |

Los umbrales son orientativos: medir primero el máximo normal por IP (p. ej. el percentil 99 durante una semana,
excluyendo las integraciones de la propia tienda) y dejar un margen amplio.

## 1. Avalancha de peticiones desde una IP (DDoS de capa 7)

Muchas peticiones desde una sola dirección en una ventana corta, normalmente contra páginas dinámicas (categoría,
búsqueda, carrito, login) y a menudo con una query string aleatoria para saltarse la full page cache. Un DDoS
volumétrico desde miles de IPs es trabajo del rate limiting de la CDN / WAF; esta alerta detecta las avalanchas de
un solo origen y las IPs más ruidosas.

**New Relic** (ventana de agregación de 1 minuto, umbral por encima de 600 durante al menos 1 minuto):

```sql
SELECT count(*) FROM Log WHERE client_ip IS NOT NULL FACET client_ip
```

Con el enriquecimiento `ipTopUrls` la alerta lleva las URLs. Sin él, la IA solo ve un número.

**Grafana / Loki** (consulta instantánea sobre 1 minuto, condición `> 0`): una serie por IP, ruta, estado y user
agent, solo para las IPs por encima del umbral. AiSentinel suma las series de cada IP, así que recibe tanto el
total como las URLs principales:

```text
topk by (client_ip) (10,
  sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
    | json client_ip, user_agent, uri, status
    | label_format uri=`{{ regexReplaceAll "\\?.*$" .uri "" }}` [1m])))
and on (client_ip)
  (sum by (client_ip) (count_over_time({job="nginx"} | json client_ip [1m])) > 100)
```

Una regla que solo hace `sum by (client_ip)` funciona como alerta, pero no da a la IA ni URLs ni user agent: se
califica como «sospechosa» y no se bloquea.

**Kibana** (regla de consulta de Elasticsearch, _Group by_ top 10 `client.ip`, `WHEN count() IS ABOVE 600 FOR THE
LAST 1 minute`, tamaño 100 limitado a los campos de la tabla anterior):

```json
{ "query": { "match_all": {} } }
```

**Bloqueo automático**: el volumen no es por sí solo evidencia de un ataque (crawlers, NAT compartido, pruebas de
carga). La IA califica la IP como «maliciosa» solo si el [contexto de negocio](#contexto-de-negocio) dice que ese
volumen nunca es legítimo.

## 2. Sondeo de secretos y ficheros de configuración

Peticiones de ficheros que nunca existen en una tienda sana y que solo pide un atacante: `.env`, `.git/`, `.aws/`,
`.ssh/`, `app/etc/env.php`, `app/etc/local.xml` (Magento 1), `wp-config.php`, `phpinfo.php`, volcados de base de
datos y copias de seguridad. Basta con una sola petición.

**New Relic** (ventana de 5 minutos, umbral por encima de 0):

```sql
SELECT count(*) FROM Log
WHERE url LIKE '%/.env%' OR url LIKE '%/.git/%' OR url LIKE '%/.aws/%' OR url LIKE '%/.ssh/%'
   OR url LIKE '%/app/etc/env.php%' OR url LIKE '%/app/etc/local.xml%' OR url LIKE '%wp-config.php%'
   OR url LIKE '%phpinfo.php%' OR url LIKE '%.sql' OR url LIKE '%.sql.gz' OR url LIKE '%.bak'
   OR url LIKE '%/backup%.zip' OR url LIKE '%/.DS_Store%'
FACET client_ip
```

**Grafana / Loki** (5 minutos, condición `> 0`):

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, user_agent, uri, status
  | uri =~ "(?i).*(/\\.env|/\\.git/|/\\.aws/|/\\.ssh/|/\\.ds_store|app/etc/env\\.php|app/etc/local\\.xml|wp-config\\.php|phpinfo\\.php|\\.sql(\\.gz)?$|\\.bak$|/backup.*\\.zip$).*"
  [5m]))
```

**Kibana** (Group by top 10 `client.ip`, `IS ABOVE 0 FOR THE LAST 5 minutes`):

```json
{
  "query": {
    "bool": {
      "filter": [
        {
          "regexp": {
            "url.original": {
              "value": ".*(/\\.env|/\\.git/|/\\.aws/|/\\.ssh/|app/etc/env\\.php|app/etc/local\\.xml|wp-config\\.php|phpinfo\\.php|\\.sql|\\.bak).*",
              "case_insensitive": true
            }
          }
        }
      ]
    }
  }
}
```

**Bloqueo automático**: sí. Es la evidencia más clara que hay; la `UrlPatternRule` por defecto también reconoce
estas rutas, y los bloqueos por reglas (rutas) pueden frenarlas para todo el mundo.

## 3. Escaneo de otras plataformas y herramientas de administración

WordPress, Joomla, phpMyAdmin, herramientas de Magento 1, actuators de Spring... Una tienda Magento 2 nunca los
sirve, así que quien pide varios de ellos está ejecutando un escáner.

**New Relic** (5 minutos, umbral por encima de 2):

```sql
SELECT count(*) FROM Log
WHERE url LIKE '%/wp-admin%' OR url LIKE '%/wp-login.php%' OR url LIKE '%/xmlrpc.php%' OR url LIKE '%/wp-content/%'
   OR url LIKE '%/phpmyadmin%' OR url LIKE '%/pma/%' OR url LIKE '%/adminer%' OR url LIKE '%/magmi%'
   OR url LIKE '%/downloader/%' OR url LIKE '%/cgi-bin/%' OR url LIKE '%/actuator%' OR url LIKE '%/vendor/phpunit/%'
   OR url LIKE '%/administrator/index.php%' OR url LIKE '%/HNAP1%' OR url LIKE '%/boaform/%'
FACET client_ip
```

**Grafana / Loki** (5 minutos, condición `> 2`):

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, user_agent, uri, status
  | uri =~ "(?i).*(/wp-admin|/wp-login\\.php|/xmlrpc\\.php|/wp-content/|/phpmyadmin|/pma/|/adminer|/magmi|/downloader/|/cgi-bin/|/actuator|/vendor/phpunit/|/administrator/index\\.php|/hnap1|/boaform/).*"
  [5m]))
```

**Kibana**: el mismo `regexp` sobre `url.original` que en el ejemplo 2 con estas rutas, umbral `IS ABOVE 2`.

**Bloqueo automático**: sí. Si la tienda sí tiene alguna de estas rutas (un blog en `/wp-content/`, por ejemplo),
quitarla de la lista.

## 4. Patrones de exploits en la URL

Inyección SQL, XSS, path traversal, Log4Shell, inyección de plantillas o de comandos en la URL o en la query string.

**New Relic** (5 minutos, umbral por encima de 0):

```sql
SELECT count(*) FROM Log
WHERE url RLIKE r'(?i).*(union(%20|\+|\s)+select|sleep\(|benchmark\(|%27(%20|\+)or(%20|\+)|<script|%3cscript|javascript:|\.\./|%2e%2e%2f|\$\{jndi:|%24%7bjndi|/etc/passwd|\{\{.*\}\}|;wget|;curl).*'
FACET client_ip
```

**Grafana / Loki** (5 minutos, condición `> 0`):

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, user_agent, uri, status
  | uri =~ "(?i).*(union(%20|\\+|\\s)+select|sleep\\(|benchmark\\(|%27(%20|\\+)or(%20|\\+)|<script|%3cscript|javascript:|\\.\\./|%2e%2e%2f|\\$\\{jndi:|%24%7bjndi|/etc/passwd|;wget|;curl).*"
  [5m]))
```

**Kibana**: `regexp` sobre `url.original` con las mismas alternativas (en sintaxis regexp de Lucene `\\(`,
`\\$`...), o un `query_string` sobre un campo de tipo `wildcard`, umbral `IS ABOVE 0`.

**Bloqueo automático**: sí. Cuidado con los falsos positivos en los términos de búsqueda
(`/catalogsearch/result/?q=...`): excluir la ruta de búsqueda si los clientes de la tienda pueden escribir esas
palabras.

## 5. User agents de escáneres conocidos

Herramientas que se identifican: `sqlmap`, `nikto`, `nuclei`, `wpscan`, `masscan`, `zgrab`, `gobuster`,
`dirbuster`, `ffuf`, `nmap`, `acunetix`, `netsparker`, `jorgee`, `fuzz faster`. Los clientes HTTP genéricos
(`curl`, `python-requests`, `Go-http-client`) no están en la lista: pueden ser las integraciones de la propia
tienda.

**New Relic** (5 minutos, umbral por encima de 0):

```sql
SELECT count(*) FROM Log
WHERE request_user_agent RLIKE r'(?i).*(sqlmap|nikto|nuclei|wpscan|masscan|zgrab|gobuster|dirbuster|ffuf|nmap|acunetix|netsparker|jorgee|fuzz faster).*'
FACET client_ip, request_user_agent
```

**Grafana / Loki** (5 minutos, condición `> 0`):

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, user_agent, uri, status
  | user_agent =~ "(?i).*(sqlmap|nikto|nuclei|wpscan|masscan|zgrab|gobuster|dirbuster|ffuf|nmap|acunetix|netsparker|jorgee|fuzz faster).*"
  [5m]))
```

**Kibana**: `regexp` (o `wildcard` con `case_insensitive`) sobre `user_agent.original`, umbral `IS ABOVE 0`.

**Bloqueo automático**: la IP, sí. El user agent también puede bloquearse como regla (en los backends de bloqueo
que admiten bloqueos por reglas), pero nunca automáticamente: el módulo solo lo propone.

## 6. Proporción alta de 404 desde una IP

Enumeración de contenido: muchas peticiones y la mayoría a recursos inexistentes. Los buscadores que siguen
rastreando productos borrados producen el mismo patrón, así que esta alerta es **para revisar**, no para bloquear.

**New Relic** (10 minutos, umbral por encima de 60):

```sql
SELECT percentage(count(*), WHERE status = 404) FROM Log
WHERE client_ip IS NOT NULL FACET client_ip HAVING count(*) > 50
```

Si la cuenta no admite `HAVING` en las condiciones de alerta, usar una condición NRQL con el porcentaje y añadir el
volumen mínimo como segunda condición, o confiar en la `ErrorRatioRule` del módulo (las peticiones mínimas y el
porcentaje son configurables).

**Grafana / Loki** (10 minutos, condición `> 0`): las series de 404 de las IPs con más de 50 peticiones y más del
60 % de 404:

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, user_agent, uri, status | status = "404" [10m]))
and on (client_ip)
(
  (sum by (client_ip) (count_over_time({job="nginx"} | json client_ip, status | status = "404" [10m]))
   / sum by (client_ip) (count_over_time({job="nginx"} | json client_ip [10m])) > 0.6)
  and on (client_ip)
  (sum by (client_ip) (count_over_time({job="nginx"} | json client_ip [10m])) > 50)
)
```

**Kibana**: dos reglas son más sencillas que una proporción: una para `http.response.status_code: 404` agrupada por
`client.ip` por encima de 50 en 10 minutos, y que la `ErrorRatioRule` del módulo decida la proporción con los
documentos que recibe.

**Bloqueo automático**: no. Dejarla como notificación; si la IP también sondea secretos o exploits, los ejemplos 2
y 4 la bloquearán.

## 7. Fuerza bruta en el login y credential stuffing

Muchos intentos de login desde una IP: el login de clientes, el login del admin (su ruta es personalizada: usar la
del proyecto, aquí `/admin`), los endpoints de token de REST y la mutación `generateCustomerToken` de GraphQL (el
cuerpo no está en el access log: contar los POST a `/graphql`).

**New Relic** (5 minutos, umbral por encima de 20):

```sql
SELECT count(*) FROM Log
WHERE request LIKE 'POST%'
  AND (url LIKE '%/customer/account/loginPost%' OR url LIKE '/admin/%' OR url LIKE '%/V1/integration/%/token%'
       OR url LIKE '%/graphql%')
FACET client_ip
```

**Grafana / Loki** (5 minutos, condición `> 20`):

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, method, user_agent, uri, status
  | method = "POST"
  | uri =~ "(?i).*(/customer/account/loginpost|^/admin/|/v1/integration/(admin|customer)/token|/graphql).*"
  | label_format uri=`{{ regexReplaceAll "\\?.*$" .uri "" }}`
  [5m]))
```

**Kibana**: `http.request.method: POST` y `url.path` entre esas rutas, agrupado por `client.ip`, por encima de 20 en
5 minutos.

**Bloqueo automático**: con revisión. Una oficina o un cliente B2B detrás de un mismo NAT puede superarlo; el
contexto de negocio debe indicar si eso es posible. El admin, en cualquier caso, debería estar restringido por IP.

## 8. Card testing en el checkout

Bots que validan tarjetas robadas: muchos intentos de pago desde una IP, normalmente como invitado y con muchos
fallos.

**New Relic** (10 minutos, umbral por encima de 5):

```sql
SELECT count(*) FROM Log
WHERE request LIKE 'POST%'
  AND (url LIKE '%/payment-information%' OR url LIKE '%/V1/guest-carts/%/order%' OR url LIKE '%/V1/carts/mine/order%')
FACET client_ip
```

**Grafana / Loki** (10 minutos, condición `> 5`):

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, method, user_agent, uri, status
  | method = "POST"
  | uri =~ "(?i).*(/payment-information|/v1/guest-carts/.*/order|/v1/carts/mine/order).*"
  | label_format uri=`{{ regexReplaceAll "/guest-carts/[^/]+/" .uri "/guest-carts/{cart}/" }}`
  [10m]))
```

El `label_format` sustituye el ID enmascarado del carrito por un marcador, así todos los intentos forman una sola
serie.

**Kibana**: `http.request.method: POST` y `url.path` coincidiendo con esos endpoints, agrupado por `client.ip`, por
encima de 5 en 10 minutos.

**Bloqueo automático**: con revisión (y antes, las herramientas antifraude del proveedor de pagos). El contexto de
negocio puede indicar cuántos pedidos hace un cliente real en 10 minutos.

## 9. Scraping del catálogo por REST / GraphQL

Competidores o agregadores que descargan el catálogo y los precios a través de la API.

**New Relic** (5 minutos, umbral por encima de 300):

```sql
SELECT count(*) FROM Log
WHERE url LIKE '%/rest/%/V1/products%' OR url LIKE '%/rest/V1/products%' OR url LIKE '%/graphql%'
FACET client_ip
```

**Grafana / Loki** (5 minutos, condición `> 0`), el mismo patrón que el ejemplo 1 restringido a la API:

```text
topk by (client_ip) (10,
  sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
    | json client_ip, user_agent, uri, status
    | uri =~ "(?i).*(/rest/.*/products|/graphql).*"
    | label_format uri=`{{ regexReplaceAll "\\?.*$" .uri "" }}` [5m])))
and on (client_ip)
  (sum by (client_ip) (count_over_time({job="nginx"} | json client_ip, uri | uri =~ "(?i).*(/rest/.*/products|/graphql).*" [5m])) > 300)
```

**Kibana**: `url.path` que empieza por `/rest/` o `/graphql`, agrupado por `client.ip`, por encima de 300 en 5
minutos.

**Bloqueo automático**: no: las integraciones de la tienda, los front-ends PWA y los marketplaces usan los mismos
endpoints. Poner los legítimos en el contexto de negocio y en _No bloquear nunca_; el resto, a un rate limit.

## Contexto de negocio

La IA decide con los datos de la alerta **y** el contexto de negocio (_Análisis con IA → Contexto de negocio_). Es el
sitio para decir qué nunca es legítimo en esta tienda, de modo que las alertas basadas en volumen puedan calificarse
como «maliciosas». Por ejemplo:

```text
Tienda B2C en España. Tráfico esperado: clientes navegando por el catálogo, la búsqueda y el checkout; buscadores
(Googlebot, Bingbot); la integración con el ERP desde 203.0.113.10 usa la API REST. Política de abuso: ningún
cliente, integración o buscador legítimo supera las 100 peticiones por minuto desde una sola IP; ese volumen contra
páginas dinámicas (catálogo, carrito, login) es un ataque de denegación de servicio de capa 7 y debe calificarse
como malicioso, salvo que la IP pertenezca a un buscador verificado o a un NAT compartido. Ningún cliente hace más
de 3 pedidos en 10 minutos.
```

Sin esa última parte, una alerta de avalancha se califica como «sospechosa» (se recomienda limitar el ritmo) y no se
bloquea automáticamente: por defecto el módulo solo trata como maliciosa la evidencia de un ataque.

## Probar las alertas

- Usar **IPs de documentación** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) en las pruebas, y enviarlas
  en la cabecera que usa la tienda para la IP del cliente (`X-Forwarded-For`, `Fastly-Client-IP`...) solo en
  entornos de pruebas.
- Empezar el bloqueo automático en **dry-run** y revisar lo «Simulado» antes de pasar a real.
- `bin/magento magelion:aisentinel:ai-analyze <id> --show-prompt` muestra exactamente lo que recibe la IA para una
  alerta: si no incluye URLs, estado o user agent, a la alerta le faltan etiquetas o enriquecimientos.
- `bin/magento magelion:aisentinel:doctor` confirma que la fuente, el verificador y el backend de bloqueo están
  listos.
