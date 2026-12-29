# xrpanel

xrpanel выдаёт и обновляет подписки OneXray и Happ для существующих серверов Xray. Администратор назначает пользователю один или несколько VPS, а агент на каждом VPS добавляет и удаляет управляемые UUID VLESS через локальный API Xray. Панель, подписки и обмен с агентами обслуживает Cloudflare Worker с базой D1. Пользовательский трафик идёт через выбранный VPS.

## Локальный запуск

Выполняйте команды из корня репозитория. Скопируйте [.dev.vars.example](.dev.vars.example) в `.dev.vars`, если файла ещё нет. Задайте ASCII-пароль в `LOCAL_ADMIN_PASSWORD` и сгенерируйте ключ для `DATA_KEY_V1` командой `openssl rand -base64 32`. При повторном запуске с той же базой сохраняйте прежний ключ.

Для запуска с Node.js 24 LTS и npm установите зависимости и примените локальные миграции.

```sh
npm ci
npm run db:local
npm run dev
```

Для запуска через Docker Compose соберите образ и запустите контейнер.

```sh
docker compose up --build -d
docker compose logs -f server
```

Откройте [127.0.0.1:8787](http://127.0.0.1:8787) и войдите как `admin` с паролем из `.dev.vars`. Вариант с Compose применяет локальные миграции при запуске и хранит D1 в `.wrangler/docker-state`. Чтобы сменить порт Compose, задайте `XRPANEL_PORT`. Локальные данные отделены от D1 в Cloudflare.

## Развёртывание в Cloudflare

Понадобятся аккаунт Cloudflare, доменная зона в этом аккаунте, одна база D1 и один Worker. Ниже `admin.example.com` — адрес панели, `sub.example.com` — адрес подписок и API агента. Замените их своими именами. Для независимой тестовой среды используйте отдельные Worker, D1, домены и ключ шифрования.

### Общая настройка

1. Создайте D1 в **Storage & databases → D1**. Запишите имя базы и её ID. Оба способа публикации используют привязку `DB` из шаблона [wrangler.deploy.jsonc](wrangler.deploy.jsonc). Имя базы по умолчанию — `xrpanel`. Для уже существующей установки используйте её текущую базу и имя Worker. Поле `name` в конфигурации Wrangler должно совпадать с именем Worker в Cloudflare.
2. В **Zero Trust → Access → Applications** создайте приложение **Self-hosted** на весь административный хост `admin.example.com`. В политике **Allow** укажите адреса администраторов. Скопируйте **Application Audience (AUD) Tag**. Хост подписок и API агента оставьте доступным без интерактивного входа в Access. Worker проверяет токен в URL подписки и ключ агента в API. [Настройка Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/)
3. В **Workers & Pages → ваш Worker → Settings → Variables and Secrets** добавьте переменные из таблицы. При создании нового Worker этот раздел появится после его первой публикации.

   | Имя | Тип | Значение |
   | --- | --- | --- |
   | `ADMIN_HOST` | Text | `admin.example.com`, без `https://` и пути |
   | `PUBLIC_HOST` | Text | `sub.example.com`, без `https://` и пути |
   | `ACCESS_ISSUER` | Text | URL команды Zero Trust, например `https://my-team.cloudflareaccess.com`, без завершающего слеша |
   | `ACCESS_AUDIENCE` | Text | AUD Tag административного приложения Access |
   | `ADMIN_EMAILS` | Text | Список разрешённых адресов через запятую |
   | `DATA_KEY_V1` | Secret | Для новой базы сгенерируйте ключ командой `openssl rand -base64 32`. Для существующей базы сохраните её ключ |

   Шаблон включает `keep_vars`, чтобы публикация сохраняла переменные, настроенные в Worker. Храните ключ шифрования вне Git и отдельно от резервных копий D1. [Переменные Worker](https://developers.cloudflare.com/workers/configuration/environment-variables/) · [Секреты Worker](https://developers.cloudflare.com/workers/configuration/secrets/)
4. После публикации и настройки Access добавьте оба Custom Domain в **Settings → Domains & Routes → Add → Custom Domain**. При обновлении существующего Worker используйте уже привязанные домены. [Подключение Custom Domain](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)

### С компьютера через Wrangler

Установите Node.js 24 LTS, получите копию репозитория и переключитесь на ветку, которую хотите развернуть. Войдите в Cloudflare и проверьте аккаунт.

```sh
npm ci
npx wrangler login
npx wrangler whoami
```

Если D1 ещё не создана через панель Cloudflare, выполните `npx wrangler d1 create xrpanel` и сохраните выданный ID. Сделайте локальную копию конфигурации.

```sh
cp wrangler.deploy.jsonc wrangler.production.jsonc
```

В `wrangler.production.jsonc` укажите имя Worker и фактические `database_name` и `database_id`. Храните этот файл локально. Проверьте конфигурацию, примените миграции к удалённой D1, затем опубликуйте Worker.

```sh
npx wrangler deploy --dry-run --config wrangler.production.jsonc
npx wrangler d1 migrations list DB --remote --config wrangler.production.jsonc
npx wrangler d1 migrations apply DB --remote --config wrangler.production.jsonc
npx wrangler deploy --config wrangler.production.jsonc
```

При первом развёртывании задайте переменные и секрет в появившемся Worker по инструкции выше, опубликуйте изменения настроек и привяжите домены. На существующей установке выполняйте тот же порядок при обновлении. Флаг `--remote` направляет миграции в D1 Cloudflare. Wrangler применяет только миграции, которых ещё нет в выбранной базе. [Миграции D1](https://developers.cloudflare.com/d1/reference/migrations/)

### Напрямую из GitHub через Cloudflare Workers Builds

1. Сделайте fork репозитория или используйте свою копию в GitHub. Шаблон рассчитан на Worker и базу с именем `xrpanel`. Если нужны другие имена, обновите `name` и `database_name` в `wrangler.deploy.jsonc` вашей ветки. Нулевой `database_id` в шаблоне заменяется во время сборки.
2. В Cloudflare подключите репозиторий через **Workers & Pages → ваш Worker → Settings → Build → Connect GitHub repository**. Если Worker ещё нет, начните с **Create application → Import a repository**. Разрешите приложению Cloudflare доступ к нужному репозиторию. Укажите production-ветку, например `main`, и оставьте корень сборки в корне репозитория. Если первый запуск сборки произошёл до настройки базы, сохраните настройки ниже и перезапустите сборку.
3. В переменных среды сборки добавьте `D1_DATABASE_ID` с ID рабочей базы. В поле **Build command** можно указать `npm run check`. Workers Builds устанавливает зависимости по `package-lock.json`. У сборочного API-токена должны быть права записи в Worker (**Workers Scripts Edit**) и D1 (**D1 Edit**) для выбранного аккаунта. Если сгенерированный токен не имеет доступа к D1, назначьте токен с нужными правами в настройках сборки. `DATA_KEY_V1` задаётся отдельно как runtime Secret Worker.
4. В поле **Deploy command** вставьте команду одной строкой. Она проверяет формат ID, создаёт конфигурацию для выбранной D1, применяет миграции и публикует Worker после их успешного завершения.

   ```sh
   printf '%s\n' "$D1_DATABASE_ID" | grep -Eq '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' && test "$D1_DATABASE_ID" != '00000000-0000-0000-0000-000000000000' && sed "s/00000000-0000-0000-0000-000000000000/$D1_DATABASE_ID/g" wrangler.deploy.jsonc > wrangler.production.jsonc && npx wrangler d1 migrations apply DB --remote --config wrangler.production.jsonc && npx wrangler deploy --config wrangler.production.jsonc
   ```

   Установите эту команду для production-ветки. Для тестирования другой ветки с публикацией создайте самостоятельную среду с собственной D1 либо отключите сборки дополнительных веток в этом Worker.
5. Перезапустите сборку или отправьте коммит в выбранную ветку. В журнале **Builds** проверьте, что миграции завершились и Worker опубликован. Последующие коммиты в production-ветке повторят этот процесс. После первой публикации завершите настройку переменных и доменов Worker. [Подключение GitHub](https://developers.cloudflare.com/workers/ci-cd/builds/git-integration/) · [Настройки Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/configuration/)

### Проверка публикации

- Команда `curl --fail https://sub.example.com/healthz` должна вернуть `{"ok":true}`. Публичный адрес нужен агентам и клиентам подписки из их обычных сетей.
- Откройте `https://admin.example.com` в приватном окне. Должен появиться вход Cloudflare Access. После входа разрешённым аккаунтом откройте «Серверы» и «Маршруты», чтобы проверить, что Worker читает D1.

## Установка агента на VPS

Понадобятся Linux с systemd, права администратора и работающий VLESS inbound Xray с RAW/TCP + REALITY или XHTTP + TLS. Агент обращается по HTTPS к публичному хосту панели и через loopback к Xray. Доступ извне к Xray API оставьте закрытым. Для соблюдения срока подписки нужна синхронизация времени на VPS. Интеграционный тест проекта использует Xray 26.11.9, агенту нужен API `GetInboundUsers` и команды `api inbounduser`, `adu`, `rmu`.

### 1. Включите локальный API Xray

Уточните путь к бинарнику, сервису и рабочему конфигу через `command -v xray` и `sudo systemctl cat xray`. Сделайте резервную копию конфига и запишите тег VLESS inbound. В существующий конфиг добавьте объект `api` с loopback-адресом. Если Xray уже использует локальный API, добавьте `HandlerService` в список его сервисов и используйте существующий адрес в настройках агента.

```json
{
  "api": {
    "tag": "api",
    "listen": "127.0.0.1:10085",
    "services": ["HandlerService"]
  }
}
```

Ниже используются типовые путь и имя сервиса, а тег `vless-in` служит примером. Подставьте ваши значения. Перезапуск Xray может прервать активные соединения, поэтому выполните его в подходящее окно.

```sh
sudo /usr/local/bin/xray run -test -c /usr/local/etc/xray/config.json
sudo systemctl restart xray
/usr/local/bin/xray api inbounduser -s=127.0.0.1:10085 -tag=vless-in
```

Если сервис читает каталог конфигов, используйте его реальный аргумент командной строки при проверке. После перезапуска проверьте подключение существующего клиента. Вывод `inbounduser` может содержать UUID. Храните его на VPS.

### 2. Добавьте сервер в панели

1. Откройте **Серверы → Добавить сервер**. Задайте имя, например `node-01`, укажите точный тег VLESS inbound и выберите транспорт.
2. Вставьте полные клиентские JSON для OneXray и Happ. Возьмите за основу рабочие профили подключения к вашему VPS. В каждом шаблоне нужен один выход VLESS. Замените UUID в `settings.vnext[0].users[0].id` или `settings.id` на `{{UUID}}`. Сохраните параметры подключения, включая совпадающий `flow` в обоих шаблонах. Для REALITY используйте клиентские параметры с публичным ключом. Серверный приватный ключ хранится на VPS.
3. Для проверки Xray временно подставьте синтетический UUID в копию каждого шаблона и выполните `xray run -test -c ПУТЬ_К_КОПИИ`. В панель сохраните шаблоны с маркером `{{UUID}}`. После сохранения запишите выданные `XRPANEL_NODE_ID` и `XRPANEL_AGENT_KEY` в защищённое хранилище. Ключ показывается при выдаче.

Чтобы обновить уже добавленный сервер, откройте **Серверы → Изменить конфигурацию**. Форма содержит сохранённые имя, транспорт и клиентские JSON OneXray/Happ. Меняйте адрес, порт и другие параметры подключения только в соответствии с рабочим конфигом Xray на VPS. Тег inbound и значение `flow` менять через эту форму нельзя: агент проверяет их при синхронизации, для другой конфигурации потребуется отдельная настройка сервера. UUID пользователей, назначения, URL подписок и ключ агента сохраняются. При параллельном изменении откройте форму заново. Если назначены наборы маршрутов, панель не позволит сохранить несовместимую маршрутизацию. Миграция D1 и переустановка агента не требуются.

### 3. Соберите и установите агент

Команды сборки выполняются из корня репозитория с Go 1.26 или новее. Проверьте архитектуру VPS через `uname -m`. Для `x86_64` используйте `amd64`, для `aarch64` — `arm64`.

```sh
mkdir -p bin
(cd agent && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -o ../bin/xrpanel-agent .)
```

Если сборка выполнена на компьютере, перенесите файлы на VPS. Замените `operator@vpn.example.com` вашим SSH-адресом. Если собирали на самом VPS, используйте локальные пути к этим файлам при установке.

```sh
ssh operator@vpn.example.com 'mkdir -p -m 700 ~/xrpanel-install'
scp bin/xrpanel-agent deploy/xrpanel-agent.service deploy/agent.env.example operator@vpn.example.com:xrpanel-install/
```

На VPS установите бинарник, unit и настройки. Команда с `test` сохраняет файл окружения при повторной установке.

```sh
sudo install -o root -g root -m 0755 ~/xrpanel-install/xrpanel-agent /usr/local/bin/xrpanel-agent
sudo install -d -o root -g root -m 0755 /etc/xrpanel
sudo test -e /etc/xrpanel/agent.env || sudo install -o root -g root -m 0600 ~/xrpanel-install/agent.env.example /etc/xrpanel/agent.env
sudo install -o root -g root -m 0644 ~/xrpanel-install/xrpanel-agent.service /etc/systemd/system/xrpanel-agent.service
sudoedit /etc/xrpanel/agent.env
```

Заполните [пример окружения](deploy/agent.env.example) вашими значениями.

| Переменная | Значение |
| --- | --- |
| `XRPANEL_PANEL` | HTTPS-адрес публичного хоста панели, например `https://sub.example.com` |
| `XRPANEL_NODE_ID`, `XRPANEL_AGENT_KEY` | ID и ключ, полученные при добавлении этого сервера |
| `XRAY_BIN` | Абсолютный путь к исполняемому Xray, доступному системному сервису |
| `XRAY_API` | Loopback-адрес и порт API, например `127.0.0.1:10085` |
| `XRAY_INBOUND` | Точный тег VLESS inbound из конфига Xray и карточки сервера |

Запустите агент и проверьте его журнал.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now xrpanel-agent
sudo systemctl status xrpanel-agent --no-pager
sudo journalctl -u xrpanel-agent -n 50 --no-pager
```

### 4. Проверьте синхронизацию

- В разделе «Серверы» должна появиться отметка последнего контакта. Если отметки нет, проверьте HTTPS с VPS командой `curl --fail https://sub.example.com/healthz` и сверьте ID и ключ. Ответ `401` от API агента указывает на проблему с ключом.
- Создайте тестового пользователя, назначьте сервер и дождитесь «Доступ выдан». При ошибке применения проверьте журнал агента, доступность loopback API и совпадение тегов inbound.
- Добавьте ссылку в выбранный клиент и проверьте подключение. После перезапуска Xray проверьте, что агент восстановил активное назначение, а прежний ручной пользователь по-прежнему подключается.

При обновлении замените бинарник и выполните `sudo systemctl restart xrpanel-agent`. Сохраняйте `/etc/xrpanel/agent.env` и состояние в `/var/lib/xrpanel`. При недоступной панели агент использует последнее состояние и удаляет истёкшие назначения по часам VPS. Чтобы вывести сервер из эксплуатации, сначала снимите назначения в панели и дождитесь статуса «Отключён». Затем остановите агент. После остановки уже применённые UUID могут оставаться в Xray до перезапуска ядра или явного удаления.

## Подписки и маршрутизация

- **OneXray.** Скопируйте ссылку OneXray из панели, выберите Remnawave и режим Complete provider configuration.
- **Happ.** Кнопка «Копировать Happ» выдаёт `?format=happ-native` со списком VLESS-ссылок и управляемым профилем маршрутизации Happ. «Копировать Happ JSON» выдаёт `?format=happ&happ_inbound=socks` с полным конфигом Xray, например для узлов с собственным DNS или политиками. Оба формата запрашивают Xray TUN в Happ Desktop. По умолчанию Happ получает имя `xrpanel` и интервал обновления один час. Для настройки доступны `HAPP_PROFILE_TITLE`, `HAPP_UPDATE_INTERVAL_HOURS`, `HAPP_SUPPORT_URL`, `HAPP_PROFILE_WEB_PAGE_URL` и `HAPP_ANNOUNCE`. [Параметры Happ](https://www.happ.su/main/ru/dev-docs/app-management#standartnye-parametry) · [Маршрутизация Happ](https://www.happ.su/main/ru/dev-docs/routing)
- **Прямые ссылки VLESS.** Откройте «Подписка» у пользователя и скопируйте `vless://` для нужного сервера после выдачи доступа. Для автоматических обновлений и наборов маршрутов используйте подписку. При смене URL подписки UUID в прямых ссылках сохраняется.
- Обновляйте подписку в клиенте по её текущей ссылке после изменения серверов или маршрутов. Действие «Переименовать» в разделе «Серверы» меняет подпись профиля при следующем обновлении подписки. Ссылка, UUID и ключ агента остаются прежними.
- Для прямого доступа к выбранным ресурсам создайте именованный набор в разделе «Маршруты» и назначьте его пользователю. Добавляйте домены с поддоменами, IPv4/IPv6, CIDR и категории GeoSite/GeoIP. Остальной трафик идёт через выбранный VPS. Используйте предпросмотр для обоих клиентов. Собственные правила маршрутизации в шаблоне могут конфликтовать с набором. После обновления подписки переподключитесь.
- Блокировка сразу закрывает выдачу по ссылке. Ранее скачанный профиль теряет доступ к VPS после применения удаления агентом. При утечке URL смените ссылку. Для прекращения доступа по уже скачанному профилю дополнительно отключите пользователя и дождитесь применения на его серверах.

Версия и контрольные суммы GeoData указаны в [src/geodata.json](src/geodata.json). Для обновления скачайте `geosite.dat`, `geoip.dat` и соответствующие файлы `.sha256sum` из одного выпуска. Выполните `python3 scripts/geodata-catalog.py ТЕГ КАТАЛОГ > geodata.json.new`. Проверьте используемые категории перед заменой каталога. [Выпуски GeoData](https://github.com/Loyalsoldier/v2ray-rules-dat/releases)

## Резервное копирование

Создавайте экспорт рабочей D1 с конфигурацией нужной среды. Если ваша база называется иначе, замените `xrpanel` её фактическим именем.

```sh
npx wrangler d1 export xrpanel --remote --config wrangler.production.jsonc --output=backup.sql
```

Храните экспорт и соответствующий `DATA_KEY_V1` в отдельных закрытых хранилищах. Без ключа значения токенов и UUID не восстанавливаются. Сохраняйте также конфиги Xray и настройки агентов.

Проверяйте импорт в отдельной D1. Перед переключением рабочей базы сверьте блокировки, ротации ссылок и назначения, изменённые после создания копии. Старый снимок может вернуть прежние права. Если агент отвергает снимок с устаревшей версией назначения, сверьте состояние на VPS с панелью до повторной регистрации.

## Версии и проверки

Версия из `package.json` отображается под логотипом панели. Для исправлений увеличивается последний разряд, для более существенных изменений — второй. Опубликованные выпуски доступны в разделе **Releases** репозитория.

Для проверки изменений выполните `npm run check` и `npm test`. Чтобы запустить интеграционные проверки, задайте `XRPANEL_TEST_XRAY` и `XRPANEL_TEST_AGENT` с путями к бинарникам и `XRPANEL_TEST_GEODATA` с путём к каталогу двух DAT-файлов.
