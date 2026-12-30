/* Device internet — view the schedule, pause/resume devices at runtime.
 *
 * SPIKE PROTOTYPE (see docs/design/device-schedule-remote-control.md).
 * The windows themselves are managed by conwrt's erx_device_schedule.py
 * (docs/DEVICE-SCHEDULE.md); this page is the runtime override surface:
 * pause = internet off for that device NOW (regardless of schedule,
 * survives reboot), resume = back on its schedule.
 */
'use strict';
'require view';
'require rpc';
'require ui';

var callStatus = rpc.declare({
	object: 'device-schedule',
	method: 'status'
});

var callPause = rpc.declare({
	object: 'device-schedule',
	method: 'pause',
	params: [ 'device' ]
});

var callResume = rpc.declare({
	object: 'device-schedule',
	method: 'resume',
	params: [ 'device' ]
});

return view.extend({
	title: _('Device internet'),

	handlePauseResume: function(dev) {
		var call = dev.paused ? callResume(dev.name) : callPause(dev.name);

		return call.then(L.bind(this.load, this))
			.then(L.bind(this.render, this))
			.catch(function(e) {
				ui.addNotification(null,
					E('p', {}, _('The router said: %s').format(e.message || JSON.stringify(e))),
					'error');
			});
	},

	renderDevice: function(dev) {
		var windows = dev.windows.map(function(w) {
			var days = (w.days && w.days.length) ? w.days.join(',') : _('every day');
			return '%s-%s %s'.format(w.start, w.stop, days);
		});

		return [
			E('td', {}, dev.name),
			E('td', {}, dev.mac),
			E('td', {}, windows.length ? windows.join('; ') : dev.scheduled ? '—' : _('not scheduled')),
			E('td', {}, dev.paused
				? E('strong', { 'style': 'color:#c00' }, _('PAUSED — internet off'))
				: _('on its schedule')),
			E('td', {}, E('button', {
				'class': dev.paused ? 'btn cbi-button-positive' : 'btn cbi-button-negative',
				'click': ui.createHandlerFn(this, 'handlePauseResume', dev)
			}, dev.paused ? _('Resume internet') : _('Pause internet')))
		];
	},

	render: function(data) {
		var rows = (data.devices || []).map(L.bind(this.renderDevice, this));

		var table = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Device')),
				E('th', { 'class': 'th' }, _('MAC')),
				E('th', { 'class': 'th' }, _('Scheduled windows')),
				E('th', { 'class': 'th' }, _('State')),
				E('th', { 'class': 'th' }, _('Action'))
			]),
			rows.length ? rows.map(function(r) { return E('tr', { 'class': 'tr' }, r); })
				: E('tr', { 'class': 'tr placeholder' },
					E('td', { 'class': 'td' }, _('%s is not installed — run erx_device_schedule.py set first')
						.format('/etc/nftables.d/90-device-schedule.nft')))
		]);

		var note = E('div', { 'class': 'alert-message info' }, [
			E('p', {}, _('Pause cuts the device\'s WAN traffic now — already-open connections included — and survives reboots. Resume restores its schedule.')),
			E('p', {}, _('Windows are managed from the command line: conwrt scripts/erx_device_schedule.py (docs/DEVICE-SCHEDULE.md).'))
		]);

		return E('div', {}, [ note, table ]);
	}
});
