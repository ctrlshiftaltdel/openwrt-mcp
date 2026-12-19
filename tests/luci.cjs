const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const plugin = 'luci/usr/libexec/rpcd/openwrt-mcp';
const acl = JSON.parse(fs.readFileSync('luci/usr/share/rpcd/acl.d/luci-app-openwrt-mcp.json'))['luci-app-openwrt-mcp'];
const menu = JSON.parse(fs.readFileSync('luci/usr/share/luci/menu.d/luci-app-openwrt-mcp.json'))['admin/services/openwrt-mcp'];
assert.deepEqual(acl.read.ubus, { 'openwrt-mcp': ['status'] });
assert.deepEqual(acl.write.ubus, { 'openwrt-mcp': ['start', 'stop', 'restart'] });
assert.deepEqual(menu.depends.acl, ['luci-app-openwrt-mcp']);
const run = (...args) => require('node:child_process').spawnSync(plugin, args, { input: '{}', encoding: 'utf8' });
assert.deepEqual(Object.keys(JSON.parse(run('list').stdout)), ['status', 'start', 'stop', 'restart']);
assert.equal(run('call', 'approve').status, 1);

const source = fs.readFileSync('luci/www/luci-static/resources/view/' + menu.action.path + '.js', 'utf8');
const data = {
	version: '0.6.0', running: true, listen: '127.0.0.1:8730',
	clients: [{ name: '<script>', policies: 1 }],
	policies: [{ client: 'observer', enabled: true, readonly: true }],
	audit: [{ client: 'observer', tool: 'ubus_call', outcome: 'OK' }]
};
for (const write of [false, true]) {
	const buttons = [];
	const page = vm.runInNewContext('(function(){' + source + '})()', {
		view: { extend: x => x }, L: { hasViewPermission: () => write },
		rpc: { declare: x => () => { assert.equal(x.method, 'status'); return data; } },
		document: { createTextNode: text => ({ text }) }, _: s => s,
		E(tag, attrs, children) {
			if (tag === 'button') buttons.push(children);
			return { tag, children };
		}
	});
	const rendered = JSON.stringify(page.render(page.load()));
	assert.ok(rendered.includes('"text":"<script>"'));
	assert.ok(rendered.includes('Read-only'));
	assert.deepEqual(buttons, write ? ['Refresh', 'Restart', 'Stop'] : ['Refresh']);
	buttons.length = 0;
	page.render({ version: '0.6.0', running: false });
	assert.deepEqual(buttons, write ? ['Refresh', 'Start'] : ['Refresh']);
}
