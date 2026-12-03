'use strict';
'require view';
'require blankvpn.transport as transport';

const modes = [['off', 'Off'], ['full', 'Whole-Network'], ['multipath', 'Multi-Path'],
['combined', 'Whole-Network + Multi-Path'], ['blocked', 'Blocked']];
const apiProviders = {
	mullvad: 'Mullvad', ivpn: 'IVPN', nord: 'NordVPN', pia: 'Private Internet Access',
	azire: 'AzireVPN', mysterium: 'Mysterium VPN'
};
const importProviders = Object.assign({}, apiProviders, {
	proton: 'Proton VPN', airvpn: 'AirVPN', express: 'ExpressVPN', hide: 'hide.me', ovpn: 'OVPN',
	urnetwork: 'URnetwork', vypr: 'VyprVPN', windscribe: 'Windscribe', other: 'Custom provider'
});
const pageNames = {
	vpn: 'VPN Login', proxy: 'Proxy Login', tor: 'Tor', groups: 'Group Lists',
	lists: 'Multi-Path Settings', network: 'Local Network', tailscale: 'Tailscale Network', system: 'System Settings'
};

// LuCI supplies its active locale's common labels. Server names and data are kept verbatim.
function localLabel(text) { return typeof _ === 'function' ? _(text) : text; }

// Create text nodes explicitly, including for router- and provider-supplied labels.
function el(tag, attrs, ...children) {
	const node = document.createElement(tag);
	for (const [key, val] of Object.entries(attrs || {})) {
		if (val === false || val == null) continue;
		if (key === 'onclick') node.addEventListener('click', val);
		else node.setAttribute(key, val === true ? '' : String(val));
	}
	for (const child of children.flat(Infinity)) {
		if (child != null && child !== false)
			node.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
	}
	return node;
}
function field(label, control, wide) {
	return el('label', { class: 'bv-field' + (wide ? ' bv-field-wide' : '') }, localLabel(label), control);
}
function input(value, opts) {
	const node = el('input', Object.assign({ type: 'text', autocomplete: 'off', spellcheck: false }, opts || {}));
	node.value = value == null ? '' : value;
	return node;
}
function area(value, rows) {
	const node = el('textarea', { rows: rows || 5, autocomplete: 'off', spellcheck: false });
	node.value = value || '';
	return node;
}
function select(pairs, current) {
	const node = el('select', {});
	for (const pair of pairs) node.appendChild(el('option', { value: pair[0] }, pair[1]));
	if (current != null && pairs.some(pair => String(pair[0]) === String(current))) node.value = current;
	return node;
}
function check(value) {
	const node = el('input', { type: 'checkbox' });
	node.checked = Boolean(value);
	return node;
}
function checkLabel(text, control) { return el('label', {}, control, text); }
function grid(...children) { return el('div', { class: 'bv-grid' }, children); }
function actions(...children) { return el('div', { class: 'bv-actions' }, children); }
function button(text, fn, primary) {
	return el('button', {
		type: 'button', class: primary ? 'btn cbi-button cbi-button-apply' : 'btn cbi-button',
		onclick: fn
	}, localLabel(text));
}
function section(title, ...children) { return el('section', {}, el('h3', {}, localLabel(title)), children); }
function detail(title, ...children) { return el('details', {}, el('summary', {}, localLabel(title)), children); }
function table(heads, rows, empty) {
	return el('div', { class: 'bv-scroll' }, el('table', {},
		el('thead', {}, el('tr', {}, heads.map(h => el('th', { scope: 'col' }, typeof h === 'string' ? localLabel(h) : h)))),
		el('tbody', {}, rows.length ? rows.map(row => el('tr', {}, row.map(cell => el('td', {}, cell)))) :
			el('tr', {}, el('td', { colspan: heads.length }, empty || 'No entries.')))));
}
function usageLabel(usage) {
	if (!usage) return '—';
	const used = Number(usage.upload || 0) + Number(usage.download || 0);
	const bytes = n => {
		const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
		let i = 0;
		while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
		return n.toLocaleString(undefined, { maximumFractionDigits: 1 }) + ' ' + units[i];
	};
	const limit = Number(usage.total || 0);
	const expiry = usage.expire ? ' · expires ' + new Date(usage.expire * 1000).toLocaleDateString() : '';
	return bytes(used) + (limit > 0 ? ' of ' + bytes(limit) : ' used') + expiry;
}
function download(name, contents, type) {
	const link = el('a', { download: name });
	const url = URL.createObjectURL(new Blob([contents], { type: type || 'application/json' }));
	link.href = url;
	document.body.appendChild(link); link.click(); link.remove();
	setTimeout(() => URL.revokeObjectURL(url), 3000);
}
function form(onSubmit, caption, ...children) {
	const node = el('form', {}, children, actions(el('button', { type: 'submit', class: 'btn cbi-button cbi-button-apply' }, localLabel(caption))));
	node.addEventListener('submit', event => { event.preventDefault(); onSubmit(event); });
	return node;
}
function lines(text) { return text.split(/\r?\n/).map(s => s.trim()).filter(Boolean); }
function checked(reply) {
	if (!reply || reply.ok === false) throw Error(reply && reply.error || 'The router did not complete the request.');
	return reply;
}
function nonempty(node, message) {
	const s = node.value.trim();
	if (!s) throw Error(message);
	return s;
}
function fileToArea(target, accept, maxBytes, onError) {
	const file = el('input', { type: 'file', accept });
	file.addEventListener('change', async () => {
		try {
			if (!file.files.length) return;
			const item = file.files[0];
			if (item.size > maxBytes) throw Error('The selected file exceeds the upload limit.');
			target.value = await item.text();
			target.dispatchEvent(new Event('input'));
		} catch (err) { onError(err); }
	});
	return file;
}

return view.extend({
	handleSaveApply: null, handleSave: null, handleReset: null,
	load: function() { return transport.status().then(checked); },

	render: function(status) {
		this.data = status;
		this.write = L.hasViewPermission() === true;
		this.page = 'vpn';
		this.provider = 'mullvad';
		this.catalogs = {};
		this.accounts = {};
		this.tests = {};
		this.testLatency = {};
		this.bulk = null;
		this.serverFilters = {};
		this.serverPages = {};
		this.working = false;
		this.banner = el('div', { class: 'bv-message', role: 'status', 'aria-live': 'polite' });
		this.routeState = el('p', {});
		this.nav = el('nav', { class: 'bv-tabs', 'aria-label': 'Blank VPN & Proxy pages' });
		this.content = el('div', {});
		this.base = el('div', { class: 'blankvpn' },
			el('link', { rel: 'stylesheet', href: L.resource('blankvpn/dashboard.css') }),
			el('header', { class: 'bv-head' }, el('h2', {}, 'Blank VPN & Proxy'), this.routeState),
			this.write && window.location.protocol === 'http:' && el('p', {}, 'Your LuCI session uses plain HTTP. Use HTTPS when entering account credentials or downloading private settings.'),
			this.nav, this.banner, this.content);
		this.redraw();
		return this.base;
	},
	redraw: function() {
		const d = this.data;
		this.labels = new Map([['', 'Unassigned'], ['direct', 'Direct'], ['blocked', 'Blocked']]);
		for (const server of d.servers || []) this.labels.set(server.id, server.name || server.id);
		for (const group of d.groups || []) this.labels.set(group.id, 'Group · ' + (group.name || group.id));
		const runtime = d.runtime || {};
		const errors = runtime.errors || [];
		if (errors.length) this.routeState.textContent = 'Routing needs attention · ' + errors[0];
		else if (d.enabled && runtime.enabled) this.routeState.textContent = 'VPN routing enabled';
		else if (d.enabled) this.routeState.textContent = 'VPN routing requested · waiting for service';
		else this.routeState.textContent = 'VPN routing off';
		this.routeState.className = d.enabled && runtime.enabled && !errors.length ? 'bv-on' : '';
		const tabs = [];
		for (const [key, name] of Object.entries(pageNames)) {
			if (key === 'tailscale' && !d.tailscale) continue;
			tabs.push(el('button', {
				type: 'button', 'aria-current': key === this.page ? 'page' : null,
				disabled: this.working, onclick: () => { if (this.bulk) this.bulk.cancel = true; this.page = key; this.notice(''); this.redraw(); }
			}, localLabel(name)));
		}
		this.nav.replaceChildren(...tabs);
		const pages = {
			vpn: this.vpnPage, proxy: this.proxyPage, tor: this.torPage,
			groups: this.groupsPage, lists: this.listsPage, network: this.networkPage,
			tailscale: this.tailscalePage, system: this.systemPage
		};
		this.content.replaceChildren(pages[this.page].call(this));
	},
	notice: function(message, error) {
		this.banner.setAttribute('role', error ? 'alert' : 'status');
		this.banner.textContent = message;
	},
	api: function(name, args) { return transport.action(name, args || {}).then(checked); },
	work: async function(fn, refresh, success) {
		if (this.working) return;
		this.working = true;
		this.base.setAttribute('aria-busy', 'true');
		this.base.inert = true;
		this.notice('Working…');
		try {
			const result = await fn();
			if (refresh) {
				this.data = checked(await transport.status());
				this.working = false;
				this.redraw();
			}
			this.notice(typeof success === 'function' ? success(result) : success || 'Saved.');
			return result;
		} catch (e) {
			if (refresh && /^Settings saved[.]/.test(e.message || '')) {
				try {
					this.data = checked(await transport.status());
					this.working = false;
					this.redraw();
				} catch (_) { /* Preserve the specific apply error when status is unavailable. */ }
			}
			this.notice(e.message || String(e), true);
		} finally {
			this.working = false;
			this.base.inert = false;
			this.base.removeAttribute('aria-busy');
		}
	},
	mutate: function(action, args, message) {
		return this.work(() => this.api(action, typeof args === 'function' ? args() : args), true, message);
	},
	refresh: function() {
		return this.work(() => this.write ? this.api('inventory_refresh', {}) : Promise.resolve(), true, 'Status refreshed.');
	},
	remove: function(kind, item, action) {
		if (window.confirm('Remove ' + kind + ' “' + (item.name || item.id) + '”?'))
			this.mutate(action, { id: item.id }, 'Removed.');
	},
	choices: function(current, optional, targets) {
		const choices = optional ? [['', optional]] : [];
		for (const s of this.data.servers || []) if (s.enabled !== false || s.id === current)
			choices.push([s.id, s.name || s.id]);
		for (const g of this.data.groups || []) if (g.enabled !== false || g.id === current)
			choices.push([g.id, 'Group · ' + (g.name || g.id)]);
		if (targets) choices.push(['direct', 'Direct'], ['blocked', 'Blocked']);
		if (current && !choices.some(p => p[0] === current)) choices.push([current, current + ' (unavailable)']);
		return choices;
	},
	labelFor: function(id) {
		return this.labels.get(id || '') || id;
	},
	vpnPage: function() {
		const provider = select(Object.entries(importProviders), this.provider);
		provider.onchange = () => { this.provider = provider.value; this.redraw(); };
		const key = this.provider;
		const parts = [];
		if (this.write) {
			parts.push(section('VPN service', field('Provider', provider)));
			if (apiProviders[key]) parts.push(this.providerPanel(key));
			parts.push(this.importVPN(key));
			parts.push(this.manualOpenVPN(key));
			parts.push(this.attachVPN());
		}
		parts.push(this.serverTable('vpn'));
		return el('div', {}, parts);
	},
	providerPanel: function(key) {
		const secret = input('', { type: 'password', required: true });
		const user = input('');
		const otp = input('', { inputmode: 'numeric', autocomplete: 'one-time-code' });
		const auth = this.accounts[key] || {};
		const parts = [];
		const login = () => this.work(async () => {
			const args = { provider: key };
			if (key !== 'mysterium') args.secret = nonempty(secret, 'Enter the provider credential.');
			if (key === 'pia') args.username = nonempty(user, 'Enter your PIA username.');
			if (key === 'ivpn' && otp.value.trim()) args.confirmation = otp.value.trim();
			const r = await this.api('provider_login', args).finally(() => { secret.value = ''; otp.value = ''; });
			this.accounts[key] = r;
			return r;
		}, true, r => r.authenticated ? 'Signed in.' : 'Provider sign-in started.');
		if (auth.authenticated) {
			parts.push(el('p', {}, 'Signed in to ' + apiProviders[key] + '.'),
				button('Sign out', () => this.work(async () => {
					await this.api('provider_logout', { provider: key }); delete this.accounts[key]; delete this.catalogs[key];
				}, true, 'Signed out.')));
		} else {
			const inputs = [];
			if (key === 'pia') inputs.push(field('PIA username', user));
			if (key !== 'mysterium') inputs.push(field(key === 'pia' ? 'Password' :
				['mullvad', 'ivpn'].includes(key) ? 'Account ID' : 'Access token', secret));
			if (key === 'ivpn') inputs.push(field('Authenticator code (if enabled)', otp));
			parts.push(form(login, 'Sign in', grid(inputs)));
			if (auth.url && key === 'mysterium') {
				try {
					const target = new URL(auth.url);
					if (target.protocol === 'https:') parts.push(el('a', { href: target.href, target: '_blank', rel: 'noreferrer noopener' }, 'Approve sign-in'));
				} catch (_) { /* Provider returned an unusable approval URL. */ }
				parts.push(button('Check approval', () => this.work(async () => {
					this.accounts[key] = await this.api('provider_poll', { provider: key });
				}, true, () => this.accounts[key].authenticated ? 'Signed in.' : 'Awaiting approval.')));
			}
			parts.push(actions(button('Check saved login', () => this.work(async () => {
				this.accounts[key] = await this.api('provider_status', { provider: key });
			}, true, () => this.accounts[key].authenticated ? 'Saved login available.' : 'No active login.'))));
		}
		const country = input('', { maxlength: 2, placeholder: 'Optional country code, e.g. CA' });
		const ipType = select([['hosting', 'Hosting'], ['residential', 'Residential']], 'hosting');
		const catalog = this.catalogs[key] || {};
		country.value = catalog.country || '';
		ipType.value = catalog.ipType || 'hosting';
		parts.push(grid(field('Country filter', country), key === 'mysterium' && field('IP type', ipType)),
			actions(button('Load servers', () => this.work(async () => {
				const args = { provider: key, country: country.value.trim().toUpperCase(), ipType: ipType.value, refresh: true };
				const reply = await this.api('provider_servers', args);
				this.catalogs[key] = Object.assign(args, { servers: reply.servers || [] });
			}, true, () => String(this.catalogs[key].servers.length) + ' servers found.'))));
		if (catalog.servers && catalog.servers.length) {
			const search = input('', { placeholder: 'Filter by name, city or country' });
			const relays = el('select', { required: true });
			const name = input('', { maxlength: 64 });
			const port = select([['51820', '51820'], ['53', '53']], '51820');
			const countries = [...new Set(catalog.servers.map(s => s.country).filter(Boolean))].sort();
			const countryPicker = select([['', 'All countries'], ...countries.map(c => [c, c])], '');
			const cityPicker = el('select', {});
			let matching = [];
			const addMatches = button('Add matching servers', () => {
				if (!matching.length || matching.length > 1024) return;
				if (!window.confirm('Add ' + matching.length + ' matching Mullvad servers to this router? Existing locations will be skipped.')) return;
				this.mutate('provider_add_many', { provider: key, server_ids: matching.map(s => s.id), port: Number(port.value), country: catalog.country || '' },
					r => r.count + ' added, ' + r.skipped + ' already saved.');
			});
			const filter = () => {
				const q = search.value.trim().toLowerCase();
				matching = catalog.servers.filter(s => (!countryPicker.value || s.country === countryPicker.value) &&
					(!cityPicker.value || s.city === cityPicker.value) && [s.name, s.id, s.country, s.city].join(' ').toLowerCase().includes(q));
				relays.replaceChildren(...matching.map(s => el('option', { value: s.id }, s.name || s.id)));
				addMatches.textContent = 'Add matching servers (' + matching.length + ')';
				addMatches.disabled = !matching.length || matching.length > 1024;
			};
			const updateCities = () => {
				const cities = new Set(catalog.servers.filter(s => !countryPicker.value || s.country === countryPicker.value).map(s => s.city).filter(Boolean));
				cityPicker.replaceChildren(el('option', { value: '' }, 'All cities'), ...[...cities].sort().map(c => el('option', { value: c }, c)));
				filter();
			};
			countryPicker.onchange = updateCities;
			search.oninput = cityPicker.onchange = filter;
			updateCities();
			parts.push(form(() => this.mutate('provider_add', () => {
				const id = nonempty(relays, 'Select a server.');
				const args = { provider: key, server_id: id, name: name.value, country: catalog.country, ipType: catalog.ipType };
				if (key === 'mullvad') {
					const existing = (this.data.servers || []).find(s => s.provider === key && s.location === id);
					if (existing) args.id = existing.id;
				}
				if (key === 'mullvad') args.port = Number(port.value);
				return args;
			}, 'Server saved.'), key === 'mullvad' ? 'Save server and port' : 'Add server', grid(field('Country', countryPicker), field('City', cityPicker), field('Search servers', search), field('Server', relays),
				field('Tunnel name (optional)', name), key === 'mullvad' && field('WireGuard port', port))));
			if (key === 'mullvad') parts.push(actions(addMatches));
		}
		return section(apiProviders[key], parts);
	},
	importVPN: function(provider) {
		const type = select([['wireguard', 'WireGuard'], ['openvpn', 'OpenVPN']], 'wireguard');
		const name = input('', { required: true, maxlength: 80 });
		const destination = select([['', 'Add a new tunnel']], '');
		const config = area('', 6); config.required = true;
		const username = input(''), password = input('', { type: 'password' }), dns = input('');
		const ov = grid(field('OpenVPN username (if required)', username), field('OpenVPN password', password));
		const update = () => {
			const imports = (this.data.servers || []).filter(s => s.kind === 'vpn' && s.provider === provider && s.type === type.value && !s.location);
			destination.replaceChildren(el('option', { value: '' }, 'Add a new tunnel'), ...imports.map(s => el('option', { value: s.id }, 'Replace ' + s.name)));
			ov.hidden = type.value !== 'openvpn';
			name.required = true;
		};
		type.onchange = update;
		destination.onchange = () => { name.required = !destination.value; };
		update();
		const upload = fileToArea(config, '.conf,.ovpn,.txt', 1024 * 1024, err => this.notice(err.message, true));
		return section('Import a VPN configuration',
			provider === 'proton' && el('p', {}, 'Generate a separate WireGuard configuration in your Proton VPN account for each tunnel. ',
				el('a', { href: 'https://account.protonvpn.com/downloads', rel: 'noreferrer noopener', target: '_blank' }, 'Open Proton downloads')),
			form(() => this.mutate('vpn_import', () => {
				const args = {
					provider, name: destination.value ? name.value.trim() : nonempty(name, 'Enter a tunnel name.'), type: type.value,
					config: nonempty(config, 'Choose a file or paste a configuration.'), dns: dns.value.trim()
				};
				if (destination.value) args.id = destination.value;
				if (type.value === 'openvpn') { args.username = username.value; args.password = password.value; }
				return args;
			}, 'VPN configuration imported.'), 'Import VPN', grid(field('Type', type), field('Import into', destination), field('Tunnel name', name),
				field('DNS override (optional)', dns), field('Configuration file', upload), field('Configuration', config, true)), ov));
	},
	manualOpenVPN: function(provider) {
		const name = input('', { required: true }), host = input('', { required: true }), port = input(1194, { required: true, type: 'number', min: 1, max: 65535 });
		const proto = select([['udp', 'UDP'], ['tcp', 'TCP']], 'udp'), dns = input('', { required: true });
		const username = input(''), password = input('', { type: 'password' }), ca = area(''), cert = area(''), key = area('');
		ca.required = true;
		const tlsKey = area(''), tlsMode = select([['', 'None'], ['auth', 'tls-auth'], ['crypt', 'tls-crypt'], ['crypt-v2', 'tls-crypt-v2']], '');
		const verify = input(''), auth = input(''), cipher = input(''), dataCiphers = input('');
		return detail('Set up OpenVPN manually', form(() => this.mutate('vpn_import', () => ({
			name: name.value.trim(), provider, type: 'openvpn', manual: {
				host: host.value.trim(), port: Number(port.value),
				proto: proto.value, dns: dns.value.trim(), ca: ca.value.trim(), username: username.value, password: password.value,
				cert: cert.value.trim(), key: key.value.trim(), tlsKey: tlsKey.value.trim(), tlsMode: tlsMode.value,
				verify: verify.value.trim(), auth: auth.value.trim(), cipher: cipher.value.trim(), dataCiphers: dataCiphers.value.trim()
			}
		}), 'OpenVPN server saved.'), 'Add OpenVPN server', grid(field('Tunnel name', name), field('Hostname or IP', host),
			field('Port', port), field('Transport', proto), field('VPN DNS resolver (IPv4)', dns),
			field('CA certificate (PEM)', ca, true), field('Username', username), field('Password', password)),
			detail('Certificates and advanced options', grid(field('Client certificate (PEM)', cert, true),
				field('Client private key (PEM)', key, true), field('TLS key mode', tlsMode), field('TLS key', tlsKey, true),
				field('Server certificate name', verify), field('Digest', auth), field('Fallback cipher', cipher), field('Data ciphers', dataCiphers)))));
	},
	attachVPN: function() {
		const name = input('', { required: true }), device = input('', { required: true, placeholder: 'wg0 or tun0' }), dns = input('', { required: true });
		return detail('Use an existing VPN interface', form(() => this.mutate('vpn_attach', () =>
			({ name: name.value.trim(), device: device.value.trim(), dns: dns.value.trim() }), 'VPN interface added.'),
			'Add interface', grid(field('Tunnel name', name), field('Linux interface', device), field('VPN DNS resolver (IPv4)', dns))));
	},
	proxyPage: function() {
		const panels = [];
		if (this.write) {
			const raw = area('', 5), name = input('');
			raw.required = true;
			panels.push(section('Import proxy servers', form(() => this.mutate('proxy_import', () =>
				({ text: nonempty(raw, 'Paste a proxy configuration.'), name: name.value.trim() }),
				r => String(r.count) + ' imported' + (r.skipped ? ', ' + r.skipped + ' skipped.' : '.')),
				'Import servers', grid(field('Server name (optional)', name), field('Configuration file',
					fileToArea(raw, '.txt,.yaml,.yml,.conf', 4 * 1024 * 1024, err => this.notice(err.message, true))),
					field('Share links, Base64 subscription or Clash YAML', raw, true)))));
			const subname = input('', { required: true }), url = input('', { type: 'password', required: true });
			const automatic = check(true);
			panels.push(section('Subscriptions', form(() => this.mutate('proxy_subscribe', () =>
				({ name: subname.value.trim(), url: url.value.trim(), auto_refresh: automatic.checked }), r => r.count == null ? 'Subscription added.' : r.count + ' servers imported.'),
				'Add subscription', grid(field('Subscription name', subname), field('Subscription URL', url)), checkLabel('Refresh automatically every six hours', automatic)),
				table(['Name', 'Servers', 'Usage', 'Last refreshed', 'Automatic refresh', 'Actions'], (this.data.subscriptions || []).map(s => [s.name, s.count, usageLabel(s.usage),
				s.updated ? new Date(s.updated * 1000).toLocaleString() : '—', s.auto_refresh ? 'Every six hours' : 'Off',
				actions(button('Refresh', () => this.mutate('proxy_refresh', { id: s.id }, 'Subscription refreshed.')),
					button(s.auto_refresh ? 'Turn auto-refresh off' : 'Turn auto-refresh on', () => this.mutate('proxy_subscription_auto',
						{ id: s.id, auto_refresh: !s.auto_refresh }, 'Subscription updated.')),
					button('Remove', () => this.remove('subscription', s, 'proxy_remove_subscription')))]), 'No subscriptions.')));
			const proto = select(['socks5', 'http', 'https', 'ss', 'vless', 'vmess', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'anytls', 'snell']
				.map(s => [s, s.toUpperCase()]), 'socks5');
			const mn = input('', { required: true }), host = input('', { required: true }), port = input('', { type: 'number', required: true, min: 1, max: 65535 });
			const user = input(''), pass = input('', { type: 'password' }), cipher = input(''), parameters = input('');
			panels.push(detail('Add a proxy manually', form(() => this.mutate('proxy_manual', () => ({
				name: mn.value.trim(), protocol: proto.value, host: host.value.trim(), port: Number(port.value),
				username: user.value, secret: pass.value, cipher: cipher.value.trim(), parameters: parameters.value.trim()
			}), 'Proxy added.'), 'Add proxy', grid(field('Name', mn), field('Protocol', proto), field('Hostname or IP', host),
				field('Port', port), field('Username or UUID', user), field('Password or key', pass), field('Cipher', cipher),
				field('Advanced link parameters', parameters, true)))));
			panels.push(this.corePanel());
		}
		panels.push(this.serverTable('proxy'));
		return el('div', {}, panels);
	},
	corePanel: function() {
		const body = el('div', {});
		return detail('Proxy cores', button('Check installed cores', () => this.work(async () => {
			const result = await this.api('proxy_cores', {});
			body.replaceChildren(table(['Core', 'Installation', 'Version'], (result.cores || []).map(c =>
				[c.name, c.installed ? 'Installed' : 'Unavailable', c.version || '—'])));
		}, false, 'Core status refreshed.')), body);
	},
	torPage: function() {
		const saved = (this.data.servers || []).find(server => server.kind === 'tor') || {};
		const name = input(saved.name || 'Tor', { required: true, maxlength: 80 });
		const country = input(saved.country || '', { maxlength: 2, pattern: '[A-Za-z]{2}', placeholder: 'Any country' });
		const lan = check(saved.lan_socks);
		const status = el('div', {});
		const panels = [];
		if (this.write) {
			panels.push(section('Tor client', form(() => this.mutate('proxy_tor', () => ({
				name: name.value.trim(), country: country.value.trim().toUpperCase(), lan_socks: lan.checked
			}), 'Tor exit saved.'), saved.id ? 'Save Tor settings' : 'Add Tor exit',
				grid(field('Exit name', name), field('Preferred exit country (two-letter code)', country)),
				actions(checkLabel('Allow SOCKS connections from the LAN', lan))),
				actions(button('Check Tor client status', () => this.work(async () => {
					const r = await this.api('proxy_tor_status', {});
					const rows = [['Bootstrap', r.bootstrap == null ? 'Unknown' : r.bootstrap + '%'],
					['Ready', r.ready ? 'Yes' : 'No']];
					if (r.local_host && r.local_port) rows.push(['Router SOCKS5', r.local_host + ':' + r.local_port]);
					if (r.lan_host && r.lan_port) rows.push(['LAN SOCKS5', r.lan_host + ':' + r.lan_port]);
					status.replaceChildren(table(['Setting', 'Value'], rows), el('p', {},
						'For manual SOCKS5 use, enable remote DNS in the client so Tor resolves destination hostnames.'));
				}, false, 'Tor client status refreshed.'))), status));
		}
		panels.push(this.serverTable('tor'));
		if (this.data.relay) panels.push(this.relayPanel(this.data.relay));
		return el('div', {}, panels);
	},
	relayPanel: function(relay) {
		const info = el('p', {}, relay.running ? 'Relay running' : (relay.enabled ? 'Relay enabled' : 'Relay off'),
			relay.reachable === true ? ' · Reachability confirmed' : relay.reachable === false ? ' · Port unreachable' : '',
			relay.error ? ' · ' + relay.error : '');
		if (!this.write) return section('Public Tor exit relay', info);
		const nickname = input(relay.nickname || '', { required: true, maxlength: 19, pattern: '[A-Za-z0-9]{1,19}' });
		const contact = input(relay.contact || '', { required: true, type: 'email' });
		const address = input(relay.address || '', { required: true });
		const port = input(relay.port || 9001, { type: 'number', min: 1, max: 65535, required: true });
		const bandwidth = input(relay.bandwidth || 1250, { type: 'number', min: 1250, max: 1000000, required: true });
		const acknowledge = check(false); acknowledge.required = true;
		return detail('Public Tor exit relay', info, el('p', {}, 'The incoming relay port must be reachable from the internet. Forward that port if this router sits behind another gateway.'),
			form(() => this.mutate('relay_save', () => ({
				enabled: true, nickname: nickname.value.trim(),
				contact: contact.value.trim(), address: address.value.trim(), port: Number(port.value),
				bandwidth: Number(bandwidth.value), acknowledge: acknowledge.checked
			}), 'Relay settings saved.'),
				relay.enabled ? 'Update relay' : 'Enable public exit relay',
				grid(field('Nickname', nickname), field('Public contact email', contact), field('Public IPv4 address', address),
					field('Incoming TCP port', port), field('Bandwidth limit (KBytes/s)', bandwidth)),
				checkLabel('I agree to allow public Tor users to reach TCP ports 80 and 443 using my public IP address.', acknowledge)),
			relay.enabled && button('Disable public exit relay', () => this.mutate('relay_save', { enabled: false }, 'Relay disabled.')));
	},
	serverTable: function(kind) {
		const heads = ['Name', 'Endpoint', 'Protocol', 'Status', 'Last test'];
		const canSelect = this.write && kind !== 'tor';
		const selected = new Set();
		const selectPage = check(false);
		selectPage.setAttribute('aria-label', 'Select servers on this page');
		if (canSelect) heads.unshift(selectPage);
		if (this.write) heads.push('Actions');
		const cache = this.serverFilters, pager = this.serverPages;
		const filter = input(cache[kind] || '', { type: 'search', placeholder: 'Filter servers', class: 'bv-filter', 'aria-label': 'Filter saved servers' });
		const body = el('div', {}), navigation = el('div', { class: 'bv-paging' });
		const batch = el('div', { class: 'bv-actions' }), count = el('span', { role: 'status' });
		let ordered = false, matching = [];
		const runTest = async s => {
			try {
				const result = await this.api('server_test', { id: s.id });
				this.tests[s.id] = this.testResult(result);
				this.testLatency[s.id] = Number.isFinite(result.latency_ms) ? result.latency_ms : Infinity;
			} catch (e) {
				this.tests[s.id] = e.message || 'Test failed.';
				this.testLatency[s.id] = Infinity;
				throw e;
			} finally { redraw(); }
		};
		const removeSelected = () => {
			if (!selected.size || !window.confirm('Remove all ' + selected.size + ' selected servers?')) return;
			this.mutate('server_delete_many', { ids: [...selected] }, 'Selected servers removed.');
		};
		const start = async () => {
			if (this.bulk || !matching.length || this.working) return;
			const rows = [...matching], job = { cancel: false };
			this.bulk = job; let tested = 0, failed = 0; redraw();
			try {
				for (const row of rows) {
					if (job.cancel) break;
					count.textContent = 'Testing ' + (tested + 1) + ' of ' + rows.length + '…';
					try { await runTest(row); } catch (_) { failed++; }
					tested++;
				}
				count.textContent = tested + ' tested, ' + failed + ' failed.';
			} finally { this.bulk = null; redraw(); }
		};
		const redraw = () => {
			const q = filter.value.toLowerCase().trim();
			const servers = (this.data.servers || []).filter(s => s.kind === kind &&
				[s.name, s.host, s.provider, s.type, s.protocol, s.id].join(' ').toLowerCase().includes(q));
			if (ordered) servers.sort((a, b) => (this.testLatency[a.id] ?? Infinity) - (this.testLatency[b.id] ?? Infinity) ||
				(a.name || a.id).localeCompare(b.name || b.id));
			matching = servers;
			if (this.write && kind !== 'tor' && servers.length) batch.replaceChildren(
				this.bulk ? button('Stop after current test', () => { this.bulk.cancel = true; }) : button('Test filtered servers', start),
				button(ordered ? 'Use saved order' : 'Sort by latency', () => { ordered = !ordered; pager[kind] = 0; redraw(); }),
				button('Select all filtered', () => { for (const s of matching) selected.add(s.id); redraw(); }),
				selected.size ? button('Clear selection', () => { selected.clear(); redraw(); }) : '',
				selected.size ? button('Remove selected (' + selected.size + ')', removeSelected) : '',
				count);
			else batch.replaceChildren();
			const size = 30, page = Math.min(Math.max(0, pager[kind] || 0), Math.max(0, Math.ceil(servers.length / size) - 1));
			const change = n => { pager[kind] = n; redraw(); };
			const title = kind === 'vpn' ? 'VPN servers' : kind === 'proxy' ? 'proxy servers' : 'Tor exits';
			const tests = this.tests;
			const visible = servers.slice(page * size, (page + 1) * size);
			selectPage.checked = visible.length > 0 && visible.every(s => selected.has(s.id));
			selectPage.indeterminate = !selectPage.checked && visible.some(s => selected.has(s.id));
			selectPage.onchange = () => {
				for (const s of visible) {
					if (selectPage.checked) selected.add(s.id);
					else selected.delete(s.id);
				}
				redraw();
			};
			body.replaceChildren(table(heads, visible.map(s => {
				const row = [s.name || s.id, [s.host, s.port].filter(Boolean).join(':'), s.protocol || s.type || s.provider || kind,
				s.enabled === false ? 'Disabled' : 'Enabled', tests[s.id] || '—'];
				if (canSelect) {
					const choice = check(selected.has(s.id));
					choice.setAttribute('aria-label', 'Select ' + (s.name || s.id));
					choice.onchange = () => { if (choice.checked) selected.add(s.id); else selected.delete(s.id); redraw(); };
					row.unshift(choice);
				}
				if (this.write) row.push(actions(button('Test', () => this.work(() => runTest(s), false, () => tests[s.id])), button(s.enabled === false ? 'Enable' : 'Disable', () =>
					this.mutate('server_edit', { id: s.id, enabled: s.enabled === false }, 'Server updated.')),
					button('Rename', () => {
						const n = window.prompt('Server name', s.name || '');
						if (n && n.trim()) this.mutate('server_edit', { id: s.id, name: n.trim() }, 'Server renamed.');
					}),
					button('Remove', () => this.remove('server', s, 'server_delete'))));
				return row;
			}), 'No matching ' + title + '.'));
			navigation.replaceChildren();
			if (servers.length) navigation.appendChild(el('span', {}, String(page * size + 1) + '–' + Math.min((page + 1) * size, servers.length) + ' of ' + servers.length));
			if (page > 0) navigation.appendChild(button('Previous', () => change(page - 1)));
			if ((page + 1) * size < servers.length) navigation.appendChild(button('Next', () => change(page + 1)));
		};
		filter.oninput = () => { cache[kind] = filter.value; pager[kind] = 0; redraw(); };
		redraw();
		return section(kind === 'vpn' ? 'Saved VPN servers' : kind === 'tor' ? 'Saved Tor exits' : 'Saved proxy servers', filter, batch, navigation, body);
	},
	testResult: function(r) {
		if (r.is_tor) return 'Tor verified' + (r.exit_ip ? ' · ' + r.exit_ip : '') + (r.latency_ms != null ? ' · ' + r.latency_ms + ' ms' : '');
		return r.message || r.detail || (r.latency_ms != null ? String(r.latency_ms) + ' ms' : 'Test completed.');
	},
	groupsPage: function() {
		const container = el('div', {}), groups = this.data.groups || [], servers = this.data.servers || [];
		const editor = group => {
			const name = input(group.name || '', { required: true }), enabled = check(group.enabled !== false);
			const ids = [...(group.servers || [])], rows = el('div', {}), add = select([], null);
			const draw = () => {
				rows.replaceChildren(...ids.map((id, i) => {
					const chosen = servers.find(s => s.id === id);
					return actions(el('span', {}, String(i + 1) + '. ' + (chosen ? chosen.name : id)),
						i > 0 && button('Move up', () => { [ids[i - 1], ids[i]] = [ids[i], ids[i - 1]]; draw(); }),
						i < ids.length - 1 && button('Move down', () => { [ids[i], ids[i + 1]] = [ids[i + 1], ids[i]]; draw(); }),
						button('Remove', () => { ids.splice(i, 1); draw(); }));
				}));
				add.replaceChildren(...servers.filter(s => s.kind !== 'tor' && !ids.includes(s.id)).map(s => el('option', { value: s.id }, s.name || s.id)));
			}; draw();
			return section(group.id ? 'Edit server group' : 'Add server group', form(() => this.mutate('group_save', () => {
				if (!ids.length) throw Error('Select at least one server.');
				return { id: group.id, name: name.value.trim(), enabled: enabled.checked, servers: ids };
			}, 'Group saved.'), 'Save group', grid(field('Group name', name), checkLabel('Enabled', enabled)), rows,
				actions(field('Server', add), button('Add to group', () => { if (add.value) { ids.push(add.value); draw(); } }))));
		};
		if (this.write) container.appendChild(editor({}));
		const edit = el('div', {});
		container.appendChild(section('Saved server groups', table(['Group', 'Failover order', 'Status', 'Actions'], groups.map(g => [
			g.name, (g.servers || []).map(id => this.labelFor(id)).join(' → '), g.enabled === false ? 'Disabled' : 'Enabled',
			this.write && actions(button('Edit', () => { edit.replaceChildren(editor(g)); edit.scrollIntoView({ block: 'nearest' }); }),
				button('Test', () => this.work(() => this.api('server_test', { id: g.id }), false, r => this.testResult(r))),
				button('Remove', () => this.remove('group', g, 'group_delete')))]), 'No saved groups.')), edit);
		return container;
	},
	listsPage: function() {
		const lists = this.data.lists || [], edit = el('div', {});
		const editor = item => {
			const name = input(item.name || '', { required: true }), exit = select(this.choices(item.server, 'Assign later', true), item.server || '');
			const enabled = check(item.enabled !== false), china = check(item.builtin === 'china');
			const text = area([...(item.domains || []), ...(item.cidrs || [])].join('\n'), 8);
			const load = fileToArea(text, '.txt,.list,.conf,.csv', 8 * 1024 * 1024, err => this.notice(err.message, true));
			return section(item.id ? 'Edit destination list' : 'Add destination list',
				form(() => this.mutate('list_save', () => {
					const domains = [], cidrs = [];
					for (const line of lines(text.value)) {
						if (line.startsWith('#')) continue;
						if (line.includes('/') || /^(?:\d+\.){3}\d+$/.test(line) || line.includes(':')) cidrs.push(line);
						else domains.push(line);
					}
					return {
						id: item.id, name: name.value.trim(), server: exit.value, enabled: enabled.checked,
						domains, cidrs, builtin: china.checked ? 'china' : ''
					};
				}, 'Destination list saved.'), 'Save list', grid(field('List name', name), field('Destination', exit),
					field('Import text file', load), field('Domains, wildcard domains and IP ranges (one per line)', text, true)),
					actions(checkLabel('Enabled', enabled), checkLabel('Include China domain and IP snapshot', china))));
		};
		const get = async id => { const reply = await this.api('list_get', { id }); return reply.list || reply; };
		const stored = section('Saved destination lists', table(['List', 'Destination', 'Status', 'Actions'],
			lists.map(item => [item.name, this.labelFor(item.server), item.enabled === false ? 'Disabled' : 'Enabled',
			this.write && actions(button('Edit', () => this.work(async () => {
				edit.replaceChildren(editor(await get(item.id))); edit.scrollIntoView({ block: 'nearest' });
			}, false, 'List loaded.')), button('Download', () => this.work(async () => {
				const r = await get(item.id);
				download('blankvpn-list.txt', [...(r.domains || []), ...(r.cidrs || [])].join('\n') + '\n', 'text/plain');
			}, false, 'List downloaded.')), button('Remove', () => this.remove('list', item, 'list_delete')))]),
			'No saved destination lists.'));
		return el('div', {}, el('p', {}, 'Domain lists use DNS answers observed by the router. Domain routing requires dnsmasq-full with nftset support. Clients using an independent encrypted DNS resolver may need IP ranges as well.'),
			this.write && editor({}), stored, edit, this.write && section('China destinations',
				el('p', {}, (this.data.china || {}).available ? 'The China snapshot is available.' : 'Download the China snapshot before assigning it to a list.'),
				button('Refresh China snapshot', () => this.mutate('china_update', {}, 'China snapshot updated.'))));
	},
	ruleFields: function(rule) {
		const mode = select(modes, rule.mode || 'off'), target = select(this.choices(rule.server, 'Choose a server'), rule.server || '');
		const kill = check(rule.kill_switch !== false), filter = check(Array.isArray(rule.list_ids));
		const lists = (this.data.lists || []).map(list => [list, check((rule.list_ids || []).includes(list.id))]);
		const serverField = field('Default server', target);
		const killField = checkLabel('Kill Switch', kill), filterField = checkLabel('Choose specific Multi-Path lists', filter);
		const listField = el('div', { class: 'bv-checks' }, lists.map(([list, node]) => checkLabel(list.name, node)));
		const update = () => {
			const useExit = ['full', 'combined'].includes(mode.value), useLists = ['multipath', 'combined'].includes(mode.value);
			serverField.hidden = !useExit;
			killField.hidden = !useExit && !useLists;
			filterField.hidden = !useLists; listField.hidden = !useLists || !filter.checked;
		};
		mode.onchange = filter.onchange = update; update();
		return {
			nodes: el('div', {}, grid(field('Routing mode', mode), serverField), actions(killField, filterField), listField),
			read: () => {
				const out = {
					mode: mode.value, server: ['full', 'combined'].includes(mode.value) ? nonempty(target, 'Choose a default server.') : '',
					kill_switch: kill.checked, list_ids: null
				};
				if (['multipath', 'combined'].includes(mode.value) && filter.checked) out.list_ids = lists.filter(([, n]) => n.checked).map(([l]) => l.id);
				return out;
			}
		};
	},
	networkPanel: function(tail) {
		const policy = (tail ? this.data.tailscale_network : this.data.network) || {};
		const enabled = Boolean(policy.enabled);
		const coverage = select([['devices', 'Only devices I choose'], ['whole', 'Whole-Network coverage']], policy.coverage || 'devices');
		const rules = this.ruleFields(policy);
		const interfaces = (this.data.interfaces || []).filter(i => !['wan', 'wan6', 'lo', 'loopback', 'tailscale0'].includes(i.name)).map(i => [i, check((policy.interfaces || ['lan']).includes(i.name))]);
		const ifacePanel = el('div', { class: 'bv-checks' }, interfaces.map(([i, node]) =>
			checkLabel(i.name + (i.device && i.device !== i.name ? ' (' + i.device + ')' : ''), node)));
		rules.nodes.hidden = coverage.value !== 'whole';
		coverage.onchange = () => { rules.nodes.hidden = coverage.value !== 'whole'; };
		const save = enable => this.mutate('network_save', () => {
			if (enable === false) return { enabled: false, scope: tail ? 'tailscale' : 'local' };
			const cfg = { coverage: coverage.value, interfaces: tail ? ['tailscale0'] : interfaces.filter(([, c]) => c.checked).map(([i]) => i.name) };
			if (!cfg.interfaces.length) throw Error('Select at least one managed interface.');
			if (tail) cfg.scope = 'tailscale';
			if (enable !== undefined) cfg.enabled = enable;
			return Object.assign(cfg, coverage.value === 'whole' ? rules.read() :
				{ mode: 'off', server: '', kill_switch: policy.kill_switch !== false });
		}, enable === false ? 'Routing disabled.' : enable === true ? 'Routing enabled.' : 'Network settings saved.');
		if (!this.write) return section(tail ? 'Tailscale routing' : 'Network coverage', el('p', {},
			(enabled ? 'Enabled' : 'Off') + ' · ' + (policy.coverage === 'whole' ? 'Whole-Network coverage' : 'Only devices I choose')));
		return section(tail ? 'Tailscale routing' : 'Network coverage', field('Coverage', coverage),
			!tail && el('div', {}, el('strong', {}, 'Managed interfaces'), ifacePanel), rules.nodes,
			actions(button('Save', () => save(undefined)), button(enabled ? 'Disable VPN' : 'Save and Enable VPN', () => save(!enabled), !enabled)));
	},
	devicePanel: function(tail) {
		const rules = (this.data.devices || []).filter(d => (d.interface === 'tailscale0') === tail);
		const discovered = tail ? ((this.data.tailscale || {}).peers || []).map(p => ({
			interface: 'tailscale0', name: p.name, ip: p.ip || (p.ips || []).find(x => !x.includes(':')) || (p.ips || [])[0]
		})) :
			(this.data.discovered || []).filter(d => d.interface !== 'tailscale0');
		const edit = el('div', {});
		const open = rule => {
			const names = tail ? [['tailscale0', 'tailscale0']] :
				(this.data.interfaces || []).map(i => [i.name, i.name + (i.device && i.device !== i.name ? ' (' + i.device + ')' : '')]);
			if (rule.interface && !names.some(p => p[0] === rule.interface)) names.push([rule.interface, rule.interface]);
			const iface = select(names, rule.interface || 'lan'), ip = input(rule.ip || '', { required: true }),
				mac = input(rule.mac || ''), name = input(rule.name || ''), enabled = check(rule.enabled !== false);
			const ipv6 = input(rule.ipv6 || '');
			const scope = (tail ? this.data.tailscale_network : this.data.network) || {};
			const bypass = check(rule.bypass);
			const allowBypass = scope.coverage === 'whole' && !scope.kill_switch && scope.mode !== 'blocked';
			const rf = this.ruleFields(rule);
			const editor = form(() => this.mutate('device_save', () => Object.assign({
				id: rule.id, interface: iface.value,
				ip: nonempty(ip, 'Enter an IP address.'), ipv6: ipv6.value.trim(), mac: tail ? '' : mac.value.trim(),
				name: name.value.trim() || ip.value.trim(), enabled: enabled.checked, bypass: allowBypass && bypass.checked
			}, rf.read()),
				'Device rule saved.'), 'Save rule', grid(field('Device name', name), field('IP address', ip), field('IPv6 address (optional)', ipv6), field('Interface', iface),
					!tail && field('MAC address (optional)', mac)), actions(checkLabel('Enabled', enabled), allowBypass && checkLabel('Bypass Whole-Network coverage for this device', bypass)), rf.nodes);
			edit.replaceChildren(section(rule.id ? 'Edit device rule' : 'Add device rule', editor,
				button('Cancel', () => edit.replaceChildren())));
			edit.scrollIntoView({ block: 'nearest' });
		};
		const mname = id => { const m = modes.find(p => p[0] === id); return m ? m[1] : id; };
		return el('div', {}, section('Device rules', actions(button('Refresh', () => this.refresh()), this.write && button('Add device rule', () => open({}))),
			table(['Device', 'Interface', 'IP address', 'MAC', 'Routing mode', 'Server', 'Status', 'Actions'],
				rules.map(d => [d.name || '—', d.interface, d.ip, d.mac || '—', mname(d.mode), d.server ? this.labelFor(d.server) : '—',
				d.enabled === false ? 'Disabled' : d.kill_switch ? 'Enabled · Kill Switch' : 'Enabled', this.write && actions(
					button('Edit', () => open(d)), button('Remove', () => this.remove('device rule', d, 'device_delete')))]), 'No saved device rules.')),
			edit, section(tail ? 'Tailnet peers' : 'Discovered devices', table(['Name', 'Interface', 'IP address', 'MAC', 'Rule'],
				discovered.map(d => {
					const rule = rules.find(r => r.interface === d.interface && ((d.mac && r.mac &&
						d.mac.toLowerCase() === r.mac.toLowerCase()) || (d.ip && d.ip === r.ip)));
					return [d.name || '—', d.interface || '—', d.ip || '—', d.mac || '—', this.write ?
						button(rule ? 'Edit rule' : 'Assign', () => open(rule || d)) : rule ? 'Assigned' : '—'];
				}), 'No devices reported.')));
	},
	networkPage: function() { return el('div', {}, this.networkPanel(false), this.devicePanel(false)); },
	tailscalePage: function() {
		const ts = this.data.tailscale || {}, links = [];
		for (const host of [ts.hostname, ...(ts.ips || [])].filter(Boolean)) {
			if (!/^[a-z0-9.:-]+$/i.test(host)) continue;
			const url = new URL(window.location.origin);
			url.pathname = (L.env && L.env.scriptname || '/cgi-bin/luci') + '/admin/services/blankvpn';
			try { url.hostname = host.includes(':') ? '[' + host + ']' : host; }
			catch (_) { continue; }
			links.push(el('a', { href: url.href, rel: 'noopener noreferrer' }, host));
		}
		return el('div', {}, section('Tailscale', el('p', {}, ts.installed ?
			[(ts.state || (ts.running ? 'Running' : 'Stopped')), ts.advertised ? 'Exit node advertised' : 'Exit node advertisement off',
			ts.approved === true ? 'Approved' : ts.advertised && ts.approved !== true ? 'Check approval in your tailnet admin console' : ''].filter(Boolean).join(' · ') :
			'Tailscale is unavailable. Install and sign in to Tailscale on this router to manage tailnet routing.'),
			actions(links), actions(button('Refresh', () => this.refresh()), this.write && ts.running &&
				button(ts.advertised ? 'Stop advertising exit node' : 'Advertise as exit node', () => this.mutate('tailscale_advertise',
					{ enabled: !ts.advertised }, ts.advertised ? 'Advertisement stopped.' : 'Exit node advertised. Check approval in the tailnet admin console.')))),
			ts.installed && this.networkPanel(true), ts.installed && this.devicePanel(true));
	},
	backupPanel: function(isPrivate) {
		const kind = isPrivate ? 'private' : 'backup';
		const password = input('', { type: 'password', autocomplete: 'new-password', minlength: 12 });
		function pass() {
			if (!isPrivate) return {};
			if (password.value.length < 12) throw Error('Enter a backup passphrase of at least 12 characters.');
			return { password: password.value };
		}
		const file = el('input', { type: 'file', accept: '.json,application/json' });
		const preview = el('div', {}), restore = button('Restore settings', () => {
			if (!window.confirm('Restore these settings on this router?')) return;
			this.mutate(kind + '_restore', () => Object.assign(pass(), { backup: pending, confirmation: token }), 'Settings restored.');
		}, true);
		let pending = null, token = '';
		const clear = () => { pending = null; token = ''; preview.replaceChildren(); restore.hidden = true; };
		clear(); file.onchange = password.oninput = clear;
		return detail(isPrivate ? 'Private backup (includes credentials)' : 'Routing policy backup',
			isPrivate && field('Encryption passphrase', password),
			actions(button('Download backup', () => this.work(async () => {
				const r = await this.api(kind + '_export', pass());
				download('blankvpn-' + (isPrivate ? 'private' : 'policy') + '.json', JSON.stringify(r.backup, null, 2));
				password.value = ''; clear();
			}, false, 'Backup downloaded.'))), field('Restore a backup file', file),
			actions(button('Preview restore', () => this.work(async () => {
				clear();
				const f = file.files[0];
				if (!f) throw Error('Select a backup file.');
				if (f.size > 30 * 1024 * 1024) throw Error('Backup exceeds the upload limit.');
				const backup = JSON.parse(await f.text());
				const r = await this.api(kind + '_preview', Object.assign(pass(), { backup }));
				if (!r.confirmation) throw Error('The router did not return a restore confirmation.');
				token = r.confirmation; pending = backup; restore.hidden = false;
				preview.replaceChildren(el('pre', {}, typeof r.summary === 'string' ? r.summary : JSON.stringify(r.summary, null, 2)));
			}, false, 'Review the restore summary.')), restore), preview);
	},
	updatePanel: function() {
		let state = this.data.update || {};
		const body = el('div', {}), reconnect = el('p', {}), panel = section('Package updates', body, reconnect);
		let polling = false;
		const active = () => ['queued', 'downloading', 'installing'].includes(state.stage);
		const status = async () => {
			state = await this.api('update_status', {});
			this.data.update = state;
			draw();
		};
		const watch = () => {
			if (polling || !active() || !this.write) return;
			polling = true;
			const check = async () => {
				if (!panel.isConnected || this.page !== 'system') { polling = false; return; }
				try { await status(); reconnect.textContent = ''; }
				catch (_) { reconnect.textContent = 'Waiting for LuCI to reconnect…'; }
				if (active()) window.setTimeout(check, 5000);
				else polling = false;
			};
			window.setTimeout(check, 5000);
		};
		const draw = () => {
			const available = this.availableUpdate || {};
			const nodes = [el('p', {}, state.message || available.message || 'Installed version ' + this.data.version)];
			if (available.installed) nodes.push(table(['Package', 'Installed', 'Published'], [
				['Blank VPN & Proxy', available.installed, available.version || '—'],
				['Proxy cores', available.cores_installed || 'Unavailable', available.version || '—']
			]), el('p', {}, [available.series && ('iStoreOS ' + available.series), available.arch].filter(Boolean).join(' · ')));
			if (this.write && !active()) {
				nodes.push(button('Check for update', () => this.work(async () => {
					this.availableUpdate = await this.api('update_check', {});
					state = { stage: 'checked', message: this.availableUpdate.message };
					draw();
				}, false, 'Update check completed.')));
				if (available.available && available.version && state.stage !== 'complete') nodes.push(button('Install ' + available.version, () => {
					if (!window.confirm('Install Blank VPN & Proxy ' + available.version + ' and restart its services?')) return;
					this.work(async () => {
						state = await this.api('update_install', { version: available.version });
						this.data.update = state;
						draw();
					}, false, 'Upgrade requested.');
				}, true));
			}
			if (this.write && state.stage && state.stage !== 'idle') nodes.push(button('Refresh update status', () => this.work(status, false, 'Update status refreshed.')));
			body.replaceChildren(...nodes);
			watch();
		};
		draw();
		return panel;
	},
	systemPage: function() {
		const runtime = this.data.runtime || {}, errors = runtime.errors || [];
		const entries = Array.isArray(runtime.exits) ? runtime.exits.map(e => [e.id, e]) : Object.entries(runtime.exits || {});
		return el('div', {}, section('Routing status',
			el('p', {}, 'Package version ' + (this.data.version || 'unknown')), actions(button('Refresh', () => this.refresh()),
				this.write && button(this.data.enabled ? 'Reapply configuration' : 'Enable VPN routing', () => this.mutate('apply', {}, 'Routing configuration applied.')),
				this.write && this.data.enabled && button('Disable VPN', () => this.mutate('disable', {}, 'Routing disabled.'))),
			errors.length > 0 && el('ul', {}, errors.map(e => el('li', {}, typeof e === 'string' ? e : e.message || JSON.stringify(e)))),
			table(['Exit', 'Interface', 'State'], entries.map(([id, e]) => [this.labelFor(id), e.device || e.ifname || e.interface || '—',
			e.error || e.state || (e.ready === true ? 'Ready' : e.ready === false ? 'Unavailable' : '—')]), 'No active exits.')),
			this.updatePanel(), this.write && section('Back up and restore', el('p', {}, 'Restore on the router that created the backup. Disable routing before restoring.'),
				this.backupPanel(false), this.backupPanel(true)));
	}
});
