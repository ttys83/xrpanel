# Интерфейсы xrpanel v1

Все тела JSON. Время в миллисекундах Unix UTC. Ошибки в форме `{"error":"code"}`. Ответы запрещают кэширование. Административные запросы требуют Cloudflare Access, а мутации требуют совпадающий `Origin`. В локальном режиме используется Basic Auth на loopback.

| Метод и путь | Данные |
| --- | --- |
| `GET /api/v1/admin/state` | `{nodes, users, assignments, audit, routeSets, publicOrigin}` без секретов. У наборов есть `rules`, `version` и `user_count` |
| `POST /api/v1/admin/nodes` | `{label, inbound, transport, onexray, happ}`. Транспорт `reality` или `xhttp`. Возвращает `{id, key}` |
| `PATCH /api/v1/admin/nodes/{id}` | `{label}`. Возвращает `{id, label}`. Имя должно быть уникальным. |
| `GET /api/v1/admin/nodes/{id}/config` | `{id,label,inbound,transport,flow,onexray,happ,revision}`. JSON-шаблоны без ключа агента и UUID пользователей; `revision` — непрозрачный маркер текущей конфигурации. |
| `PATCH /api/v1/admin/nodes/{id}/config` | `{label,inbound,transport,onexray,happ,revision}`. Возвращает `{id,label,revision}`. При несовпадении ревизии — `409 stale_version`; изменении inbound или flow — `409 node_agent_config_locked`. Конфликт с назначенными наборами маршрутов — `409 routing_conflict`. Ключ агента, назначения и UUID не меняются. |
| `POST /api/v1/admin/nodes/{id}/key` | Смена ключа агента, возвращает `{id, key}` |
| `POST /api/v1/admin/users` | `{name, enabled, expires_at, nodes, route_set_id?}`. Срок и набор допускают `null`, узлы передаются массивом ID. Возвращает `{id, token}` |
| `PATCH /api/v1/admin/users/{id}` | Полное состояние, как при создании, плюс ожидаемый `version`. Возвращает `{id, version}` или `409` |
| `GET /api/v1/admin/users/{id}/link` | Возвращает `{token, vless:[{label,url}]}`. Каждая ссылка `vless://` соответствует готовому назначению с действующим доступом |
| `POST /api/v1/admin/users/{id}/link` | Отзывает прежний URL, возвращает новый `{token}` |
| `GET /api/v1/admin/routes/catalog` | `{version, geosite, geoip}` с доступными категориями |
| `POST /api/v1/admin/routes` | `{name,domains,ips,geosite,geoip}`. Списки передаются массивами строк. Возвращает `{id,version}` |
| `PATCH /api/v1/admin/routes/{id}` | Те же поля и ожидаемый `version`. Возвращает `{id,version}` |
| `DELETE /api/v1/admin/routes/{id}` | `{version}`. Возвращает `{id}` или `409`, если набор используется либо его версия устарела |
| `POST /api/v1/admin/routes/preview` | `{node_id,format,domains,ips,geosite,geoip}`. Для `happ-native` возвращает `{routing_profile,geodata_version}`. Для JSON возвращает `{default_outbound,direct_outbound,routing,inbounds,geodata_version}`. UUID в превью отсутствует. При конфликте шаблона возвращает `409` |
| `GET /sub/{token}?format=onexray\|happ` | JSON-массив профилей. Для набора с категориями передаёт заголовок `routing` с адресами DAT. Опция `happ_inbound=socks` доступна для `format=happ`. Ответ с ней передаёт `tun-type: xray` и добавляет локальный SOCKS-вход при пустых входах и наличии доменных правил. Прежний `happ_tun` игнорируется. `400` при неверном формате или параметре, `404` при отсутствии доступа, `503` если готовых профилей нет |
| `GET /sub/{token}?format=happ-native` | Текстовый список VLESS-ссылок и нативный профиль Happ в заголовке `routing` или отдельной строкой в теле при большом размере. При снятии набора передаёт `routing-enable: 0` и `happ://routing/off`. Если часть конфигурации требует полного JSON, возвращает `422 happ_native_use_json` без отключения отдельных узлов |
| `GET /healthz` | `{ok:true}` |

## Агент

Агент использует только публичный хост и передаёт `Authorization: Bearer <key>`. Ключ привязан к одному узлу.

- `GET /api/v1/agent/state` возвращает `{node_id, inbound, flow, generation, entries}`. Запись содержит `{user_id, version, uuid, active, expires_at, reported}`. `active` учитывает назначение и блокировку. Срок проверяется агентом отдельно. Снимок включает ранее снятые назначения, пока сохраняется пользователь.
- `POST /api/v1/agent/report` принимает `{entries:[{user_id,version,status}]}`, до 25 записей. Состояния `ready`, `removed`, `error`. Ответ `{applied:[true,false]}` соответствует порядку запроса. `false` означает устаревшую версию, чужое назначение или уже изменившееся требуемое состояние. Пустой массив обновляет время контакта.
