# Интерфейсы xrpanel v1

## Контракты 1.3.0

Все административные запросы остаются под Cloudflare Access/Origin; доставка агента и подписки — под прежними ключами и URL. Изменения согласуются через version/revision.

- Узел: POST /api/v1/admin/nodes принимает {label,inbound,model}; GET/PATCH /api/v1/admin/nodes/:id/config отдаёт/принимает {id,label,inbound,model,revision}. model — version:1, transport:xhttp, address, port, sni, path и допустимые host, mode, alpn, fingerprint, extra, clients. Не меняйте inbound и ранее выданный endpoint без сохранённого прежнего входа. Для назначенного узла изменение endpoint требует явного old_entry_verified.
- GET /api/v1/admin/models/preflight — редактированный отчёт по моделям и маршрутам, без закрытого пути; POST /models/apply — полный revision-bound план с положительными доказательствами standard_verified и client_verified по каждому узлу. До deployment используйте [защищённую офлайн-проверку](docs/profile-migration.md) и CAS.
- POST /api/v1/admin/users/:id/deactivate {version}; DELETE /api/v1/admin/users/:id {version}; выдача закрывается немедленно, удаление ждёт подтверждения отзыва. GET /api/v1/admin/archive — обезличенные ID и выведенные узлы; история сохраняется.
- POST /api/v1/admin/nodes/:id/reconnect {revision} возвращает одноразовый новый ключ для **того же VPS**. POST /nodes/:id/retire {revision}; POST /nodes/:id/retire/confirm {revision,confirmed:true,proof:"local_revocation_verified"} только после фактического локального отзыва. Серверный key не является drain-токеном.
- GET /api/v1/admin/users/:id/traffic?from=...&to=...&granularity=hour|day[&node_id=...] — UTC epoch ms, правая граница исключена, ответ содержит total, lifetime, nodes, series, timezone, bucket_from/bucket_to. Статусы complete/partial/no_data; отсутствие данных — null, не 0; значения больше безопасного JS integer передаются десятичной строкой. Почасовые 90 дней, дневные/итог бессрочно; старые агенты продолжают control plane без статистики.
- POST /api/v1/agent/traffic с прежним Bearer: {stream_id,seq,payload,digest}; payload — строка JSON {samples:[{user_id,from,to,upload,download,complete,reason}]}, максимум 25, digest — SHA-256 точных bytes payload, пакет идемпотентен. ACK возвращает тот же stream_id/seq/digest. POST /api/v1/agent/traffic/drain {stream_id,seq,token_hash} — отдельная ограниченная авторизация поздней очереди только после вывода; ключ retired node не получает state. 429 — очередь сохраняется, отзыв не блокируется.
- Наборы маршрутов имеют mode:exclude (совпало напрямую) или selective (совпало через VPN), прочее наоборот; старые наборы exclude. Preview и подписка используют одну логику. Direct VLESS не передаёт маршруты.
- GET /api/v1/admin/geodata — active/available/previous/available_verified/rollback_ready/checked_at; POST /geodata/check, /geodata/activate {version}, /geodata/rollback. Верифицированное immutable-зеркало требуется до активации и отката; проверка и активация разделены.
- GET /api/v1/admin/state добавляет lifecycle/revocation, diagnostics, версии Xray/Nginx/agent, traffic_30d, xrayRelease, geodata; releaseInfo сохраняет старый v1.2.1 bootstrap при прежнем pin и отдельно включает новые capabilities.
- Прежние поля agent state/report и URL подписок сохранены. Нижеследующие описание RAW/REALITY, full-JSON admin inputs и ручная отметка клиента относятся к 1.2.x; они не являются поддерживаемым способом создавать узлы в 1.3.0.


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

## Регистрация VPS (1.2)

Все ответы private, no-store. Секреты передаются только в Authorization по HTTPS, не в URL. На admin-host обязательны Access и тот же Origin для изменений; на public-host доступны только методы агента, публичной регистрации и подписки. Worker не запрашивает внешние адреса из дескриптора.

| Метод | Вход → результат |
|---|---|
| POST /api/v1/admin/enrollments | `{mode?: "auto" либо "vless",label?}` → 201: безопасный вид заявки, ID и одноразовый `secret` (32 случайных байта, base64url). TTL 15 минут. |
| GET /api/v1/admin/enrollments | Список кратких заявок без секретов; также в admin/state. Там же `agentRelease:{version,tag,ready,command?}` (версия агента, точный тег и только при действующей паре pin/version — команда). |
| GET /api/v1/admin/enrollments/{id} | Статус, revision, expires_at, последнее время пробы, безопасный дескриптор, тег, клиентские поля и их источники, проверенные JSON и признак представимости native. |
| PATCH /api/v1/admin/enrollments/{id} | `{revision, label?, tag?, client?, source?,sources?,onexray?,happ?}`. Поля client — строгий объект transport,address,port,sni,flow и соответствующие поля транспорта; значения источников detected/vless/manual. Пара JSON необязательна; допускает только безопасные клиентские свойства. Без формально пригодного API/endpoint/flow подтверждение невозможно. Ошибки 400, 409; введённые данные не надо сбрасывать. |
| POST /api/v1/admin/enrollments/{id}/approve | `{revision}` → тот же node_id даже после потери успешного ответа. Атомарные запись узла, связь и audit. `approved` означает «Ожидает агента», не доказательство внешнего доступа. |
| POST /api/v1/admin/enrollments/{id}/cancel | `{}`; только до одобрения и TTL, без удаления узлов. |
| POST /api/v1/enroll/claim | Bearer одноразового приглашения, `{attempt_hash,key_hash,descriptor}` → 200 `{id,status,expires_at}`. Go сначала надёжно записывает два разных локальных секрета 0600, хеши — SHA-256 от UTF-8 строк секрета, unpadded base64url. Повтор с исходной парой восстанавливает попытку, вторая пара отклоняется. |
| POST /api/v1/enroll/status | Bearer отдельного секрета попытки, `{id,descriptor?}`. Только одобренной попытке — node_id, inbound, flow. Дескриптор обновляет доказательство проверки; конфигурация администратора не заменяется. Окно получения результата — 10 минут после одобрения. После него ранее сгенерированный ключ узнаёт только свой узел обычной авторизацией /agent/state. Неверный секрет возвращает 401 без уточнений. |
| POST /api/v1/agent/report | Обратная совместимость: необязательный `health:{api_ok,inbound,agent_version,xray_version,issue}`. Доказательство относится к фактически проверенному тегу. Пустой legacy report подтверждает только контакт. Первый авторизованный report помечает одобренную заявку connected. |
| POST /api/v1/admin/nodes/{id}/client-check | `{checked:true/false}` — отметка проверки оператором с внешнего клиента. Сама проверка не осуществляется Worker. |

Дескриптор: hostname, версии, service_ok, api_ok, issue-код, ограниченный массив candidates с тегом, транспортом, локальным IP/портом, результатом GetInboundUsers, вариантами flow/SNI/shortId и при наличии разрешёнными публичными подсказками. Не передаются исходный Xray JSON, stdout, чужие UUID, privateKey, TLS-материалы, API-адрес, скрытые заголовки. Произвольные поля/структуры не принимаются. Все ограничения доступа остаются в штатных store/Agent API.

Начиная с 1.2.1, JSON подписок OneXray и Happ всегда использует плоский VLESS `settings` для совместимости с Xray 26.12.22. Сохранённые одноадресные шаблоны с `vnext` по-прежнему принимаются и преобразуются только при выдаче JSON; редактирование, native/direct VLESS, идентификаторы и версия назначения не меняются.

С панели 1.2.2 `agentRelease.version` и `tag` берутся из доверенного `agent/release.json`, независимо от версии панели в package.json. `ready=true` означает, что задана совпадающая версия агента и синтаксически корректный SHA-256. Сетевой запрос не выполняется; проверку фактического pin обеспечивает команда до исполнения bootstrap. Существующий агент `1.2.1` использует неизменённый исторический тег `v1.2.1`; будущие агенты — `agent-vX.Y.Z`. Никаких изменений в протоколе агента или D1 нет.

Формат `agentRelease` и API агента не зависят от алгоритма подписи выпуска. Доверенный pin SHA-256 по-прежнему фиксирует конкретный bootstrap, который проверяет подпись ECDSA P-256/SHA-256 и хеши артефактов. См. [инструкцию выпуска](docs/agent-release.md).

Публичные запросы ограничены размером 128 KiB и частотой по IP/минуте (claim 55, status 600). Ежечасная очистка удаляет подсчёт попыток, закрывает секреты восстановления и удаляет завершённые/истёкшие заявки старше 7 суток. Для давно одобренных, но ещё не вышедших на связь узлов очищает диагностические данные без удаления узла/ключа/назначений. Audit фиксирует переходы и ID, а не тело. Подписки проверяют актуальное ready, как в 1.1.7.
