const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const plugin = 'luci/usr/libexec/rpcd/openwrt-mcp';
const acl = JSON.parse(fs.readFileSync('luci/usr/share/rpcd/acl.d/luci-app-openwrt-mcp.json'))['luci-app-openwrt-mcp'];
const menu = JSON.parse(fs.readFileSync('luci/usr/share/luci/menu.d/luci-app-openwrt-mcp.json'))['admin/services/openwrt-mcp'];

// 1. Strict ACL separation: read-only vs lifecycle write methods; no exec/approve exposed.
assert.deepEqual(acl.read.ubus, { 'openwrt-mcp': ['status'] });
assert.deepEqual(acl.write.ubus, { 'openwrt-mcp': ['start', 'stop', 'restart', 'enable', 'disable', 'check_update', 'update'] });
assert.deepEqual(menu.depends.acl, ['luci-app-openwrt-mcp']);

// 2. rpcd exec plugin whitelist checks.
const run = (...args) => require('node:child_process').spawnSync(plugin, args, { input: '{}', encoding: 'utf8' });
assert.deepEqual(Object.keys(JSON.parse(run('list').stdout)), ['status', 'start', 'stop', 'restart', 'enable', 'disable', 'check_update', 'update']);
assert.equal(run('call', 'approve').status, 1);
assert.equal(run('call', 'exec').status, 1);
assert.equal(run('call', ';id').status, 1);

// 3. View rendering, XSS escaping, write-permission gating, MFA/rollback/resources/update display.
const source = fs.readFileSync('luci/www/luci-static/resources/view/' + menu.action.path + '.js', 'utf8');
const data = {
	version: '0.6.0',
	running: true,
	autostart: true,
	listen: '127.0.0.1:8730',
	allow_exec: false,
	pending_approvals: 2,
	rollback: { active: true, configs: ['network'], deadline: '2026-12-19T12:05:00Z', remaining_sec: 45, probe_status: 'checking' },
	resources: { daemon_rss_kb: 12288, daemon_cpu_sec: 0.42, system_mem_total_kb: 2097152, system_mem_available_kb: 1572864, loadavg: ['0.10', '0.08', '0.05'] },
	update: { auto_update: true, interval: '7d', repo: 'ctrlshiftaltdel/openwrt-mcp', latest_version: '0.7.0', update_available: true, last_check: '2026-12-21T00:00:00Z' },
	clients: [{ name: '<script>', profile: 'observer', policies: 1, max_per_min: 60, mfa_enrolled: true }],
	policies: [{ client: 'observer', enabled: true, readonly: true, max_per_min: 60 }],
	audit: [{ time: '2026-12-19T12:00:00Z', client: 'observer', tool: 'system_status', outcome: 'OK' }],
	denied: [{ time: '2026-12-19T12:01:00Z', client: 'observer', tool: 'exec', outcome: 'DENIED' }]
};

for (const write of [false, true]) {
	const buttons = [];
	const page = vm.runInNewContext('(function(){' + source + '})()', {
		view: { extend: x => x },
		L: { hasViewPermission: () => write },
		rpc: { declare: x => () => { assert.equal(x.method, 'status'); return data; } },
		document: { createTextNode: text => ({ text }) },
		_: s => s,
		E(tag, attrs, children) {
			if (tag === 'button') buttons.push(children);
			return { tag, children };
		}
	});
	const rendered = JSON.stringify(page.render(page.load()));
	assert.ok(rendered.includes('"text":"<script>"'), 'XSS text node escaping failed');
	assert.ok(rendered.includes('Read-only whitelist'), 'missing read-only whitelist label');
	assert.ok(rendered.includes('Enrolled'), 'missing MFA status');
	assert.ok(rendered.includes('45s'), 'missing rollback countdown');
	assert.ok(rendered.includes('WAN check: checking'), 'missing WAN probe status');
	assert.ok(rendered.includes('12.0 MB'), 'missing daemon RSS');
	assert.ok(rendered.includes('DENIED'), 'missing denied audit table');
	assert.ok(rendered.includes('Enabled (7d)'), 'missing auto-update interval display');
	assert.ok(rendered.includes('0.7.0 (Update available)'), 'missing latest version display');
	assert.deepEqual(buttons, write ? ['Refresh', 'Restart', 'Stop', 'Disable autostart', 'Check for updates', 'Update now'] : ['Refresh']);

	buttons.length = 0;
	page.render({ version: '0.6.0', running: false, autostart: false });
	assert.deepEqual(buttons, write ? ['Refresh', 'Start', 'Enable autostart', 'Check for updates'] : ['Refresh']);
}

// 4. Verify Simplified Chinese .po file covers every _(...) string in the LuCI view.
const po = fs.readFileSync('luci/po/zh_Hans/openwrt-mcp.po', 'utf8');
const i18nKeys = [...source.matchAll(/_\('([^']+)'\)/g)].map(m => m[1]);
assert.ok(i18nKeys.length > 20, 'expected i18n keys in LuCI view');
for (const key of new Set(i18nKeys)) {
	assert.ok(po.includes('msgid "' + key + '"'), 'missing zh_Hans translation for: ' + key);
}
console.log('LuCI checks passed (' + new Set(i18nKeys).size + ' i18n keys verified)');
