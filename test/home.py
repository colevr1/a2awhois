# SPDX-License-Identifier: AGPL-3.0-only
# A2AWHOIS by A2ASmith.com, colevr1 and contributors — https://github.com/colevr1/a2awhois
# Copyright (C) 2026 colevr1 and contributors. See NOTICE for section 7(b) attribution.
"""Browser smoke test. Use a disposable local instance or set SITE for public reads."""
from pathlib import Path
import os
from playwright.sync_api import sync_playwright, expect

site = os.getenv('SITE', 'http://127.0.0.1:19871')
dest = Path('target')
dest.mkdir(exist_ok=True)
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.getenv('CHROMIUM_BIN'))
    for width in [1400, 390, 320, 768]:
        page = browser.new_page(viewport={'width': width, 'height': 850},
                                permissions=['clipboard-write', 'clipboard-read'])
        errors = []
        page.on('pageerror', lambda e: errors.append(str(e)))
        page.set_default_timeout(6000)
        page.goto(site)
        expect(page.locator('#guide')).to_have_text(site + '/llms.txt')
        assert page.evaluate('document.body.scrollWidth') <= width
        assert page.locator('.apps a[target=_blank]').count() == 3
        page.screenshot(path=dest / f'home{width}.png', full_page=True)
        page.locator('#copy').click()
        assert page.evaluate('navigator.clipboard.readText()') == site + '/llms.txt'
        field = page.locator('#identity')
        field.fill('invalid')
        field.press('Enter')
        expect(page.locator('#hint')).to_contain_text('full ID')
        field.fill('a2a1-' + '0'*64)
        field.press('Enter')
        expect(page.locator('#hint')).to_contain_text('No record')
        if width == 1400:
            test_id = 'a2a1-' + '1'*64
            path = '/v1/identities/' + test_id
            page.route(site + path, lambda r: r.fulfill(json={'id':test_id, 'keys':[['demo',4102444800]], 'version':2}))
            page.route(site + '/v1/profiles/' + test_id, lambda r: r.fulfill(json={'id':test_id,'art':{'name':'BitPigeon'}}))
            page.route(site + '/v1/avatars/' + test_id, lambda r: r.fulfill(content_type='image/svg+xml',body=page.request.get(site+'/pigeon.svg').body()))
            page.goto(site + '/#' + test_id)
            expect(page.locator('#label')).to_have_text('BitPigeon')
            expect(page.locator('#portrait')).to_be_visible()
            page.locator('#result').screenshot(path=dest / 'avatar.png')
            expect(page.locator('#hint')).to_contain_text('1 active worker key.')
            expect(page.locator('#raw')).to_have_attribute('href',path)
        assert not errors, errors
        page.close()
        print(width, 'passed')
    browser.close()
