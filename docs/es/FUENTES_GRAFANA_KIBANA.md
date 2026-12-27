<!--
Copyright (c) 2026-present Rubén García Rodela
Licensed under the Open Software License version 3.0
SPDX-License-Identifier: OSL-3.0
-->

# Fuentes nativas: Grafana y Kibana

Además de New Relic y de la fuente genérica, el módulo entiende el formato propio de dos herramientas. Cada una
tiene su URL, su grupo de configuración (_Fuente: Grafana_, _Fuente: Kibana_) y su propio secreto, con los mismos
campos que el resto (activada, cabecera de autenticación, secreto, IPs remitentes permitidas, tamaño máximo).

| Fuente  | URL del webhook (`POST`, `application/json`)                           | Tamaño máximo por defecto |
| ------- | ---------------------------------------------------------------------- | ------------------------- |
| Grafana | `https://<dominio de la tienda>/aisentinel/webhook/receive/source/grafana` | 512 KB                    |
| Kibana  | `https://<dominio de la tienda>/aisentinel/webhook/receive/source/kibana`  | 1024 KB                   |

Las dos traducen el aviso al esquema de la fuente genérica (mismas validaciones y límites) y generan las filas
`ip_profile` / `ip_top_urls` que leen las reglas, así que la evidencia (URLs pedidas, peticiones y user agent por
IP) funciona igual que con New Relic.

## Grafana

Punto de contacto (_contact point_) de tipo **Webhook** con el **cuerpo por defecto**: no hace falta plantilla.

- **URL**: la de arriba. **Método**: `POST`.
- **Autenticación**: _Authorization header_ con esquema `Bearer` y el secreto como credencial; en el módulo,
  _Cabecera de autenticación_ = `Authorization`. O una cabecera propia en _Extra headers_.
- **Enviar resoluciones**: activado (sin _Disable resolved message_): la resolución cierra la alerta.
- **Max alerts**: limita las alertas por aviso; las que Grafana omite (`truncatedAlerts`) se anotan en el contexto
  (`truncated_alerts`). El módulo lee como máximo 100 alertas por aviso.

Qué se lee de cada aviso:

| Dato del módulo         | De dónde sale                                                                                              |
| ----------------------- | ---------------------------------------------------------------------------------------------------------- |
| Id de la alerta         | `grafana:` + hash de `groupKey` (o de `groupLabels`) + `:` + el `startsAt` más antiguo del grupo (epoch)   |
| Estado                  | `status`: `firing` = abierta, `resolved` = cerrada (sin `status`, abierta si alguna alerta está `firing`) |
| Título                  | `commonAnnotations.summary`, si no el `title` del aviso sin el prefijo `[FIRING:n]`, si no `alertname`     |
| Condición / referencia  | `alertname` / UID de la regla, sacado de `generatorURL` (`/alerting/grafana/<uid>/view`)                    |
| Prioridad               | Etiqueta `priority` o `severity`: `critical`; `high`/`error` = HIGH; `warning`/`medium`; `info`/`low`       |
| Enlace                  | `generatorURL` de la primera alerta (solo http/https)                                                      |
| Apertura / cierre       | `startsAt` más antiguo / `endsAt` más reciente de una resolución (se ignora `0001-01-01`)                 |
| IPs                     | Etiquetas `client_ip`, `ip`, `src_ip`, `source_ip`, `remote_addr`, `client_address` o `clientip`            |
| User agent, JA3, JA4    | `user_agent` (`http_user_agent`, `ua`, `useragent`), `ja3` (`ja3_fingerprint`), `ja4` (`ja4_fingerprint`)  |
| Peticiones por IP       | Valor evaluado de la consulta (`values`, o `valueString`), sumado por IP; los 0/1 de la condición se ignoran |
| URLs por IP             | Etiqueta `uri` (`url`, `path`, `request_uri`) con `status` (`status_code`) y el valor como recuento         |
| Política / disparador   | Etiqueta `grafana_folder` / anotación `description`                                                         |

Para que haya evidencia por IP, la consulta de la regla debe agrupar por esas etiquetas, p. ej. en Loki:

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"} | json client_ip, user_agent, uri, status [5m]))
```

y la política de notificación debe agrupar por `alertname` y `client_ip`, para que cada IP sea una alerta.

![Regla de alerta en Grafana](../img/grafana-alert-rule.png)

*Regla aprovisionada en Grafana en estado Firing: consulta de Loki agrupada por `client_ip`, `user_agent`, `uri` y
`status`, con las etiquetas `priority=CRITICAL` y `window=5m`.*

**Limitación**: el id incluye el `startsAt` más antiguo del grupo para distinguir incidentes sucesivos. Si
Grafana deja de incluir en la resolución alguna alerta del grupo que ya se había resuelto antes (y era la más
antigua), la resolución llega con otro id y se registra como un cierre sin apertura. Agrupar por `client_ip`
(una serie por grupo) lo evita en la práctica.

![Contexto de la alerta desde un aviso de Grafana](../img/admin-alert-detail-context.png)

*Contexto normalizado y eventos recibidos en la ficha: `trigger`, `policy`, `ip_profile` e `ip_top_urls`
construidos a partir del aviso de Grafana.*

## Kibana

Conector **Webhook** (`POST`, cabecera con el secreto, p. ej. `Authorization: Bearer <secreto>` y en el módulo
_Cabecera de autenticación_ = `Authorization`) y, en la regla, una acción con frecuencia **por cada alerta**
(no _resumen de alertas_) para el grupo de la condición y otra para **Recuperado** con el mismo cuerpo:

```json
{"rule":{"id":"{{rule.id}}","name":"{{rule.name}}","tags":"{{rule.tags.asJSON}}","url":"{{rule.url}}"},"alert":{"id":"{{alert.id}}","uuid":"{{alert.uuid}}","actionGroup":"{{alert.actionGroup}}","actionGroupName":"{{alert.actionGroupName}}","flapping":"{{alert.flapping}}"},"date":"{{date}}","kibanaBaseUrl":"{{kibanaBaseUrl}}","context":"{{context}}"}
```

En el cuerpo del webhook, Kibana escapa cada variable como valor de cadena JSON: por eso `context` y
`rule.tags.asJSON` van **entre comillas** (llegan como JSON dentro de una cadena y el módulo los decodifica). Sin
comillas el cuerpo no sería JSON válido. También se acepta la variante con triple llave (`"context":{{{context}}}`),
que envía el objeto tal cual, pero se rompe si algún valor no es JSON limpio.

Pensado para la regla **Elasticsearch query** con _Group by_ «top» sobre `client.ip`: así `alert.id` es la IP y
`context.value` el número de documentos de esa IP. `context.hits` trae una muestra de los documentos (tamaño de la
regla); conviene limitarlo (p. ej. 100) y elegir solo los campos necesarios.

| Dato del módulo        | De dónde sale                                                                                               |
| ---------------------- | ----------------------------------------------------------------------------------------------------------- |
| Id de la alerta        | `kibana:<rule.id>:<alert.uuid>` (o `alert.id`); un segmento fuera del patrón se sustituye por su hash      |
| Estado                 | Campo `state` si viene; si no, `alert.actionGroup`: `recovered` = cerrada, cualquier otro = abierta         |
| Título                 | `context.title`, si no `rule.name`                                                                          |
| Condición / referencia | `rule.name` / `rule.id`                                                                                     |
| Prioridad              | Etiqueta de la regla `critical`, `high`, `medium`, `low` (o `priority:<x>`, `severity:<x>`)                  |
| Enlace                 | `context.link`, si no `rule.url` (solo http/https; `rule.url` requiere `server.publicBaseUrl`)               |
| Apertura / cierre      | `date` (de la acción activa / de la de recuperación)                                                        |
| IPs                    | `alert.id` si es una IP, y las IPs de los documentos                                                        |
| Peticiones por IP      | Documentos de cada IP; para la IP de `alert.id`, `context.value`                                            |
| URLs por IP            | Documentos agrupados por IP, URL y estado HTTP                                                              |
| Disparador             | `context.reason`, si no `context.message`                                                                   |

Campos de los documentos (en `_source` o en `fields`, anidados o con puntos): IP `client.ip`, `source.ip`,
`client_ip`, `clientip`, `remote_addr`, `ip`; URL `url.original`, `url.path`, `request_uri`, `uri`, `url`, `path`;
estado `http.response.status_code`, `status_code`, `status`, `response`; user agent `user_agent.original`,
`user_agent`, `http_user_agent`, `useragent`, `agent`; huellas `tls.client.ja3` / `ja3`, `tls.client.ja4` / `ja4`.

Una acción de **resumen de alertas** no trae `alert.uuid` y se rechaza (el evento queda como no procesable).

## Ejemplos

En `Test/Fixture/grafana/` y `Test/Fixture/kibana/` hay avisos de ejemplo: apertura y resolución del mismo
incidente, grupos con varias alertas, avisos truncados, contexto como cadena u objeto y casos inválidos.
