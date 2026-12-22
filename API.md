# Интерфейсы xrpanel v1

Все тела JSON. Время в миллисекундах Unix UTC. Ошибки в форме `{"error":"code"}`. Ответы запрещают кэширование. Административные запросы требуют Cloudflare Access, а мутации требуют совпадающий `Origin`. В локальном режиме используется Basic Auth на loopback.

| Метод и путь | Данные |
| --- | --- |
| `GET /api/v1/admin/state` | `{nodes, users, assignments, audit, publicOrigin}` без секретов |
| `POST /api/v1/admin/nodes` | `{label, inbound, transport, onexray, happ}`. Транспорт `reality` или `xhttp`. Возвращает `{id, key}` |
| `POST /api/v1/admin/nodes/{id}/key` | Смена ключа агента, возвращает `{id, key}` |
| `POST /api/v1/admin/users` | `{name, enabled, expires_at, nodes}`; срок допускает `null`, узлы передаются массивом ID. Возвращает `{id, token}` |
| `PATCH /api/v1/admin/users/{id}` | Полное состояние, как при создании, плюс ожидаемый `version`. Возвращает `{id, version}` или `409` |
| `GET /api/v1/admin/users/{id}/link` | Возвращает текущий `{token}` |
| `POST /api/v1/admin/users/{id}/link` | Отзывает прежний URL, возвращает новый `{token}` |
| `GET /sub/{token}?format=onexray\|happ` | JSON-массив профилей. `400` при неверном формате, `404` при отсутствии доступа, `503` если готовых профилей нет |
| `GET /healthz` | `{ok:true}` |

## Агент

Агент использует только публичный хост и передаёт `Authorization: Bearer <key>`. Ключ привязан к одному узлу.

- `GET /api/v1/agent/state` возвращает `{node_id, inbound, flow, generation, entries}`. Запись содержит `{user_id, version, uuid, active, expires_at, reported}`. `active` учитывает назначение и блокировку. Срок проверяется агентом отдельно. Снимок включает ранее снятые назначения, пока сохраняется пользователь.
- `POST /api/v1/agent/report` принимает `{entries:[{user_id,version,status}]}`, до 25 записей. Состояния `ready`, `removed`, `error`. Ответ `{applied:[true,false]}` соответствует порядку запроса. `false` означает устаревшую версию, чужое назначение или уже изменившееся требуемое состояние. Пустой массив обновляет время контакта.
