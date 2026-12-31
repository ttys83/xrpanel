"""Real Chromium and Miniflare, synthetic local secrets only. Usage: python3 tests/onboarding-ui.py [artifacts_dir]."""
import base64, hashlib, json, os, re, secrets, subprocess, sys, tempfile, time
from pathlib import Path
from playwright.sync_api import sync_playwright,expect
destination=Path(sys.argv[1]) if len(sys.argv)>1 else None
panel_version=json.loads(Path('package.json').read_text())['version']
agent_release=json.loads(Path('agent/release.json').read_text())
def sha(s): return base64.urlsafe_b64encode(hashlib.sha256(s.encode()).digest()).decode().rstrip('=')
def code(): return secrets.token_urlsafe(32)
with tempfile.TemporaryDirectory() as td:
 path=Path(td)/'origin'; proc=subprocess.Popen(['node','tests/ui-fixture.mjs',str(path)])
 try:
  for _ in range(120):
   if path.exists():break
   time.sleep(.1)
  origin=path.read_text(); login={'username':'admin','password':'local-test'}
  with sync_playwright() as pw:
   browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_BIN','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage','--no-proxy-server'])
   for width in [1440,390,320]:
    ctx=browser.new_context(viewport={'width':width,'height':920},http_credentials=login,permissions=['clipboard-read','clipboard-write'])
    page=ctx.new_page();ex=[];wires=[];page.on('pageerror',lambda e:ex.append(str(e)))
    page.on('request',lambda r:wires.append((r.url,r.post_data or '')));page.set_default_timeout(6500)
    page.goto(origin+'/');expect(page.locator('.brand-version')).to_have_text('v.'+panel_version)
    if width<760: page.get_by_role('button',name='Навигация').click()
    page.get_by_role('button',name='Серверы',exact=True).click()
    page.get_by_role('button',name='Подключить VPS',exact=True).click()
    expect(page.get_by_role('heading',name='Новое подключение')).to_be_visible()
    expect(page.get_by_text('Версия агента '+agent_release['version']+' ('+agent_release['tag']+')',exact=False)).to_be_visible()
    page.get_by_role('button',name='Создать приглашение').click()
    expect(page.get_by_role('heading',name='Ожидаем VPS')).to_be_visible()
    page.get_by_role('button',name='Скопировать команду').click()
    command=page.evaluate('navigator.clipboard.readText()');assert 'sha256sum -c' in command and '/releases/download/'+agent_release['tag']+'/install-agent.sh' in command
    expect(page.get_by_text('Агент '+agent_release['version']+' · выпуск '+agent_release['tag'],exact=False)).to_be_visible()
    page.get_by_role('button',name='Скопировать код').click();invite=page.evaluate('navigator.clipboard.readText()');assert len(invite)==43 and invite not in command
    page.reload();expect(page.get_by_role('heading',name='Ожидаем VPS')).to_be_visible();assert not page.get_by_role('button',name='Скопировать код').count()
    anchor=page.url.split('/')[-1];key,attempt=code(),code()
    def cand(tag):return {'tag':tag,'transport':'xhttp','listen':'127.0.0.1','port':20000,'api_ok':True,'flows':[''],'snames':[],'short_ids':[]}
    ds={'hostname':'fixture-'+str(width),'agent_version':'1.2.0','xray_version':'26.11.9','service_ok':True,'api_ok':True,'issue':'','candidates':[cand('east'),cand('west')]}
    response=ctx.request.post(origin+'/api/v1/enroll/claim',headers={'Authorization':'Bearer '+invite},data={'key_hash':sha(key),'attempt_hash':sha(attempt),'descriptor':ds});assert response.status==200,response.text()
    expect(page.get_by_role('heading',name='Проверить подключение')).to_be_visible();page.get_by_label('Локальный inbound',exact=True).select_option('west')
    page.get_by_role('button',name='Импортировать VLESS').click()
    raw_id='00000000-0000-4000-8000-000000000057';link='vless://'+raw_id+'@vpn-'+str(width)+'.example:443?security=tls&type=xhttp&sni=edge.example&path=%2Fedge&mode=packet-up'
    page.get_by_label('Рабочая VLESS-ссылка').fill(link+'&unknown=private-test');page.get_by_role('button',name='Применить ссылку').click()
    expect(page.get_by_text('Параметры этой ссылки нельзя перенести без потерь.',exact=False)).to_be_visible()
    page.get_by_label('Рабочая VLESS-ссылка').fill(link);page.get_by_role('button',name='Применить ссылку').click()
    expect(page.get_by_label('Публичный адрес',exact=True)).to_have_value('vpn-'+str(width)+'.example')
    page.get_by_role('button',name='Сохранить черновик').click();expect(page.get_by_text('Черновик сохранён',exact=False)).to_be_visible()
    page.reload();expect(page.get_by_label('Публичный адрес',exact=True)).to_have_value('vpn-'+str(width)+'.example')
    assert all(raw_id not in a+b and 'private-test' not in a+b for a,b in wires)
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    if destination:
     destination.mkdir(parents=True,exist_ok=True);page.screenshot(path=str(destination/('wizard-review-'+str(width)+'.png')),full_page=True)
    page.get_by_role('button',name='Подключить',exact=True).click();expect(page.get_by_role('heading',name='Ожидает агента')).to_be_visible()
    r=ctx.request.post(origin+'/api/v1/agent/report',headers={'Authorization':'Bearer '+key},data={'entries':[],'health':{'api_ok':True,'inbound':'west','agent_version':'1.2.0','xray_version':'26.11.9','issue':''}});assert r.ok,r.text()
    expect(page.get_by_role('heading',name='Сервер подключён')).to_be_visible()
    page.get_by_role('button',name='Назначить пользователя').click();expect(page.get_by_role('heading',name='Назначить пользователя')).to_be_visible()
    assert not ex,ex
    ctx.close()
   browser.close()
 finally:
  proc.terminate();proc.wait(timeout=10)
print('Chromium desktop/mobile 1440/390/320: genuine add/claim/approve/report over HTTP; no raw link transmitted.')
