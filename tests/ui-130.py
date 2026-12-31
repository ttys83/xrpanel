"""Cross-size Chromium acceptance against the actual local Worker fixture, no production data."""
import os,subprocess,tempfile,time,sys,re
from pathlib import Path
from playwright.sync_api import sync_playwright,expect
with tempfile.TemporaryDirectory() as d:
  originfile=Path(d)/'origin'
  proc=subprocess.Popen(['node','tests/ui-130-fixture.mjs',str(originfile)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
  try:
    for _ in range(300):
      if originfile.exists(): break
      if proc.poll() is not None: raise RuntimeError(proc.stdout.read().decode())
      time.sleep(.1)
    origin=originfile.read_text()
    with sync_playwright() as pw:
      browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_BIN','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--no-proxy-server'])
      for width,scale in [(320,1),(390,2),(1440,1),(3840,1),(5120,1),(2560,2)]:
        ctx=browser.new_context(viewport={'width':width,'height':920},device_scale_factor=scale,has_touch=width<500,http_credentials={'username':'admin','password':'local-test'})
        page=ctx.new_page(); err=[];page.on('pageerror',lambda e:err.append(str(e)));page.goto(origin)
        expect(page.get_by_role('checkbox',name='Только активные')).to_be_visible(timeout=15000)
        expect(page.get_by_role('button',name='Действия · Тестовый пользователь')).to_be_visible()
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        toggle=page.get_by_role('checkbox',name='Только активные');toggle.check()
        expect(page.get_by_role('button',name='Неактивный тестовый пользователь',exact=True)).not_to_be_visible()
        page.get_by_role('button',name='Тестовый пользователь',exact=True).click()
        expect(page.get_by_role('button',name='Трафик',exact=True)).to_be_visible()
        page.get_by_role('button',name='Трафик',exact=True).click()
        expect(page.get_by_text('За выбранный период',exact=True)).to_be_visible(timeout=15000)
        expect(page.get_by_text('За всё время',exact=True)).to_be_visible()
        expect(page.get_by_text('↑ ≈ 3 МиБ',exact=True).first).to_be_visible()
        expect(page.get_by_text('↓ ≈ 6 МиБ',exact=True).first).to_be_visible()
        expect(page.get_by_label('Период (UTC)')).to_be_visible()
        page.get_by_label('VPS',exact=True).select_option(label='Тестовый VPS 1')
        expect(page.get_by_text('↑ ≈ 1 МиБ',exact=True).first).to_be_visible(timeout=15000)
        if len(sys.argv)>1:
          Path(sys.argv[1]).mkdir(parents=True,exist_ok=True);page.screenshot(path=str(Path(sys.argv[1])/f'traffic-{width}-{scale}.png'),full_page=False)
        page.get_by_label('Период (UTC)').select_option('yesterday')
        expect(page.get_by_text('За выбранный период',exact=True)).to_be_visible(timeout=15000)
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        page.get_by_role('button',name='Назад к пользователям').click()
        expect(page.get_by_role('checkbox',name='Только активные')).to_be_visible()
        trigger=page.get_by_role('button',name='Действия · Тестовый пользователь');trigger.focus();expect(trigger).to_be_focused()
        trigger.press('Enter');expect(trigger).to_have_attribute('aria-expanded','true')
        expect(page.get_by_role('button',name='Прямые ссылки',exact=True)).to_be_visible()
        page.keyboard.press('Escape')
        expect(page.get_by_role('button',name='Прямые ссылки',exact=True)).not_to_be_visible()
        if width<500:
          page.get_by_role('button',name='Навигация').tap()
        page.get_by_role('button',name='Маршруты',exact=True).click()
        page.get_by_role('button',name='Тестовый маршрут',exact=True).click()
        page.get_by_label('Режим',exact=False).select_option('selective')
        expect(page.get_by_text('Совпадения → VPN; остальной трафик → напрямую.',exact=True)).to_be_visible()
        page.get_by_role('button',name='Показать правила').click()
        expect(page.locator('.route-preview')).to_contain_text('default_outbound')
        expect(page.locator('.route-preview')).to_contain_text('xrpanel-direct')
        page.get_by_role('button',name='Закрыть',exact=True).click()
        if width<500:
          page.get_by_role('button',name='Навигация').tap()
        page.get_by_role('button',name='Серверы',exact=True).click()
        page.get_by_role('button',name='Действия · Тестовый VPS 1').click()
        page.get_by_role('button',name='Переподключить агента',exact=True).click()
        expect(page.get_by_text('Только для того же физического VPS',exact=False)).to_be_visible()
        page.get_by_role('button',name='Закрыть',exact=True).click()
        page.get_by_role('button',name='Действия · Тестовый VPS 1').click()
        page.get_by_role('button',name='План перенастройки VPS',exact=True).click()
        expect(page.get_by_role('heading',name='План перенастройки VPS',exact=True)).to_be_visible()
        page.get_by_label('Домен VPS',exact=True).fill('vpn.example')
        page.get_by_label('E-mail для Certbot',exact=True).fill('operator@example.test')
        page.get_by_role('button',name='Подготовить команду плана').click()
        expect(page.get_by_label('Команда проверки',exact=True)).to_have_value(re.compile(r'--deploy-vps reconfigure-plan'))
        expect(page.get_by_label('Команда применения',exact=True)).not_to_be_visible()
        page.get_by_label('PLAN_ID',exact=True).fill('a'*64)
        page.get_by_label('План проверен; согласен на краткий перезапуск Xray',exact=True).check()
        page.get_by_role('button',name='Подготовить команду применения').click()
        q=page.get_by_label('Команда применения',exact=True).input_value()
        assert '--deploy-vps reconfigure-apply' in q and '--plan-id' in q and '--panel' not in q
        page.get_by_role('button',name='Закрыть',exact=True).click()
        page.get_by_role('button',name='Подключить VPS').click()
        for choice in ['Развернуть чистый VPS','Подключить настроенный VPS','Импортировать VLESS','Вручную']:
          expect(page.get_by_role('group').get_by_text(choice,exact=True)).to_be_visible()
        page.get_by_text('Вручную',exact=True).click()
        page.get_by_role('button',name='Открыть редактор').click()
        expect(page.get_by_label('Публичный адрес',exact=True)).to_be_visible()
        expect(page.get_by_label('Полный JSON OneXray',exact=True)).not_to_be_visible()
        assert not err,err
        ctx.close()
        print('PASS',width,scale,flush=True)
      browser.close()
  finally:
    proc.terminate();proc.communicate(timeout=10)
