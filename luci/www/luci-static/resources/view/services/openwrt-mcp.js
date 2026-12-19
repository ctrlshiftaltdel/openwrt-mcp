'use strict';
'require view';
'require rpc';
'require ui';

function method(name) {
	return rpc.declare({ object: 'openwrt-mcp', method: name, reject: true });
}

const status = method('status');
const commands = { start: method('start'), stop: method('stop'), restart: method('restart') };

function text(value) {
	return document.createTextNode(value == null || value === '' ? '—' : String(value));
}

function table(title, columns, rows) {
	const body = rows.map(row => E('tr', { 'class': 'tr' },
		row.map(v => E('td', { 'class': 'td', 'style': 'overflow-wrap:anywhere' }, [text(v)]))));
	if (!body.length)
		body.push(E('tr', { 'class': 'tr' }, [E('td', { 'class': 'td', colspan: columns.length }, _('No entries'))]));
	return E('div', { 'class': 'cbi-section', 'style': 'overflow-x:auto' }, [
		E('h3', {}, title),
		E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, columns.map(c => E('th', { 'class': 'th' }, c))),
			...body
		])
	]);
}

return view.extend({
	load: function() { return status(); },

	render: function(data) {
		if (!data || !data.version)
			throw new Error(_('Unable to read OpenWrt MCP status.'));
		const buttons = [E('button', { 'class': 'btn', click: () => window.location.reload() }, _('Refresh'))];
		const change = (name, label) => {
			if (!L.hasViewPermission())
				return;
			buttons.push(E('button', { 'class': 'btn cbi-button-action', click: async (event) => {
				if (!window.confirm(label + '? ' + _('Stopping the service discards approvals and interrupts MCP sessions.')))
					return;
				const button = event.currentTarget;
				button.disabled = true;
				try {
					const result = await commands[name]();
					if (!result.ok)
						throw new Error(_('Service action failed'));
					window.setTimeout(() => window.location.reload(), 1200);
				}
				catch (err) {
					button.disabled = false;
					ui.addNotification(null, E('p', {}, [text(err.message)]), 'error');
				}
			} }, label));
		};
		if (data.running) {
			change('restart', _('Restart'));
			change('stop', _('Stop'));
		}
		else {
			change('start', _('Start'));
		}
		return E('div', {}, [
			E('h2', {}, 'OpenWrt MCP'),
			E('p', {}, [text([data.running ? _('Running') : _('Stopped'), data.version, data.listen].join(' · '))]),
			E('div', { 'class': 'right' }, buttons),
			E('p', {}, _('Use a trusted SSH terminal for pairing, policy changes and approvals.')),
			table(_('Paired clients'), [_('Client'), _('Policies')],
				(data.clients || []).map(c => [c.name, c.policies])),
			table(_('Configured policies'), [_('Client'), _('Tools'), _('Scope'), _('Expires'), _('Status')],
				(data.policies || []).map(p => [p.client, p.readonly ? _('Read-only') : (p.tools || []).join(', '),
					(p.scopes || []).join(', '), p.expires || _('Never'),
					!p.enabled ? _('Disabled') : p.expired ? _('Expired') : p.shadowed ? _('Restricted') : _('Enabled')])),
			table(_('Recent operations'), [_('Time'), _('Client'), _('Tool'), _('Result')],
				(data.audit || []).slice().reverse().map(a => [a.time, a.client, a.tool, a.outcome]))
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
