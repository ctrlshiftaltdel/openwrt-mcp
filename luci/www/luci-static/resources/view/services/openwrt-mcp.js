'use strict';
'require view';
'require rpc';
'require ui';

function method(name) {
	return rpc.declare({ object: 'openwrt-mcp', method: name, reject: true });
}

const callStatus = method('status');
const commands = {
	start: method('start'),
	stop: method('stop'),
	restart: method('restart'),
	enable: method('enable'),
	disable: method('disable'),
	check_update: method('check_update'),
	update: method('update')
};

function text(value) {
	return document.createTextNode(value == null || value === '' ? '—' : String(value));
}

function formatMB(kb) {
	if (!kb || kb <= 0)
		return '—';
	return (kb / 1024).toFixed(1) + ' MB';
}

function kvRow(label, value) {
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left', 'width': '33%' }, [E('strong', {}, label)]),
		E('td', { 'class': 'td left' }, [text(value)])
	]);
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

function profileLabel(p) {
	if (p === 'observer' || p === 'readonly')
		return _('Observer (Read-only)');
	if (p === 'operator')
		return _('Operator');
	if (p === 'admin')
		return _('Administrator');
	return p || _('Custom');
}

return view.extend({
	load: function() { return callStatus(); },

	render: function(data) {
		if (!data || !data.version)
			throw new Error(_('Unable to read OpenWrt MCP status.'));

		const canWrite = L.hasViewPermission();
		const buttons = [E('button', { 'class': 'btn', click: () => window.location.reload() }, _('Refresh'))];

		const addAction = (name, label, confirmMsg) => {
			if (!canWrite)
				return;
			buttons.push(E('button', { 'class': 'btn cbi-button-action', click: async (event) => {
				if (confirmMsg && !window.confirm(confirmMsg))
					return;
				const button = event.currentTarget;
				button.disabled = true;
				try {
					const result = await commands[name]();
					if (!result || !result.ok)
						throw new Error((result && result.error) || _('Service action failed'));
					window.setTimeout(() => window.location.reload(), 1200);
				}
				catch (err) {
					button.disabled = false;
					ui.addNotification(null, E('p', {}, [text(err.message)]), 'error');
				}
			} }, label));
		};

		const stopWarn = _('Stopping or restarting the service discards pending approvals and interrupts MCP sessions.');
		if (data.running) {
			addAction('restart', _('Restart'), _('Restart') + '? ' + stopWarn);
			addAction('stop', _('Stop'), _('Stop') + '? ' + stopWarn);
		}
		else {
			addAction('start', _('Start'), null);
		}

		if (data.autostart)
			addAction('disable', _('Disable autostart'), null);
		else
			addAction('enable', _('Enable autostart'), null);

		const upd = data.update || null;
		addAction('check_update', _('Check for updates'), null);
		if (upd && upd.update_available)
			addAction('update', _('Update now'), _('Update now') + '? ' + stopWarn);

		const res = data.resources || {};
		const loadStr = (res.loadavg && res.loadavg.length) ? res.loadavg.join(' / ') : '—';
		const memStr = res.system_mem_total_kb
			? formatMB(res.system_mem_available_kb) + ' / ' + formatMB(res.system_mem_total_kb)
			: '—';
		const daemonMem = res.daemon_rss_kb ? formatMB(res.daemon_rss_kb) : '—';
		const daemonCPU = res.daemon_cpu_sec != null ? res.daemon_cpu_sec.toFixed(2) + ' s' : '—';

		const overviewRows = [
			kvRow(_('Service status'), data.running ? _('Running') : _('Stopped')),
			kvRow(_('Version'), data.version),
			kvRow(_('Listen address'), data.listen),
			kvRow(_('Autostart'), data.autostart ? _('Enabled') : _('Disabled')),
			kvRow(_('Pending approvals'), String(data.pending_approvals || 0)),
			kvRow(_('Exec tool'), data.allow_exec ? _('Enabled') : _('Disabled (default)')),
			kvRow(_('Daemon memory (RSS) / CPU time'), daemonMem + ' · ' + daemonCPU),
			kvRow(_('System available / total memory'), memStr),
			kvRow(_('System load average'), loadStr)
		];

		if (upd) {
			const autoUpdateStr = upd.auto_update
				? _('Enabled') + ' (' + (upd.interval || '7d') + ')'
				: _('Disabled');
			overviewRows.push(kvRow(_('Auto-update'), autoUpdateStr));
			if (upd.latest_version) {
				const latestStr = upd.update_available
					? upd.latest_version + ' (' + _('Update available') + ')'
					: upd.latest_version + ' (' + _('Up to date') + ')';
				overviewRows.push(kvRow(_('Latest version'), latestStr));
			}
			if (upd.last_check)
				overviewRows.push(kvRow(_('Last update check'), upd.last_check));
		}

		if (data.rollback && data.rollback.active) {
			const rb = data.rollback;
			let rbText = (rb.configs || []).join(', ') + ' (' + String(rb.remaining_sec || 0) + 's · ' + (rb.deadline || '') + ')';
			if (rb.probe_status && rb.probe_status !== 'disabled') {
				const probeLabels = {
					checking: _('WAN check: checking'),
					passed: _('WAN check: passed'),
					failed: _('WAN check: failed'),
					skipped_offline: _('WAN check: skipped (offline)')
				};
				rbText += ' · ' + (probeLabels[rb.probe_status] || rb.probe_status);
			}
			overviewRows.push(kvRow(_('Auto-rollback countdown'), rbText));
		}

		const sections = [
			E('h2', {}, _('OpenWrt MCP')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Manage service status and inspect clients, policies, MFA, approvals, and audit records. Use a trusted SSH terminal for pairing, policy changes, and approvals.')),
			E('div', { 'class': 'cbi-section' }, [
				E('div', { 'class': 'right', 'style': 'margin-bottom:0.8em' }, buttons),
				E('table', { 'class': 'table' }, overviewRows)
			]),
			table(_('Paired clients'),
				[_('Client'), _('Profile'), _('Policies'), _('Rate limit'), _('Expires'), _('MFA')],
				(data.clients || []).map(c => [
					c.name,
					profileLabel(c.profile),
					c.policies,
					c.max_per_min ? c.max_per_min + '/min' : '—',
					c.expires || _('Never'),
					c.mfa_enrolled ? _('Enrolled') : _('Not enrolled')
				])),
			table(_('Configured policies'),
				[_('Client'), _('Profile'), _('Tools'), _('Scope'), _('Rate limit'), _('MFA'), _('Expires'), _('Status')],
				(data.policies || []).map(p => [
					p.client,
					profileLabel(p.readonly ? 'observer' : p.profile),
					p.readonly ? _('Read-only whitelist') : (p.tools || []).join(', '),
					(p.scopes || []).join(', '),
					(p.max_per_min || 60) + '/min',
					(p.mfa_tools && p.mfa_tools.length) ? p.mfa_tools.join(', ') : _('Off'),
					p.expires || _('Never'),
					!p.enabled ? _('Disabled') : p.expired ? _('Expired') : p.shadowed ? _('Restricted') : _('Enabled')
				])),
			table(_('Recent operations'),
				[_('Time'), _('Client'), _('Tool'), _('Result')],
				(data.audit || []).slice().reverse().map(a => [a.time, a.client, a.tool, a.outcome])),
			table(_('Recent denied requests'),
				[_('Time'), _('Client'), _('Tool'), _('Result')],
				(data.denied || []).slice().reverse().map(a => [a.time, a.client, a.tool, a.outcome]))
		];

		return E('div', {}, sections);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
