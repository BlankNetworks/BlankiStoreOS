'use strict';
'require view';
'require blankvpn.transport as transport';
'require blankvpn.locale as locale';

const modes = [['off', 'Off'], ['full', 'Whole-Network'], ['multipath', 'Multi-Path'],
['combined', 'Whole-Network + Multi-Path'], ['blocked', 'Blocked']];
const vpnServices = {
	airvpn: 'AirVPN', azire: 'AzireVPN', express: 'ExpressVPN', hide: 'hide.me', ivpn: 'IVPN',
	mullvad: 'Mullvad', mysterium: 'Mysterium VPN', nord: 'NordVPN', openvpn: 'OpenVPN',
	other: 'Other VPN', ovpn: 'OVPN', pia: 'Private Internet Access', proton: 'Proton VPN',
	urnetwork: 'URnetwork', vypr: 'VyprVPN', windscribe: 'Windscribe'
};
const loginFields = {
	azire: 'AzireVPN API token', ivpn: 'IVPN account ID', mullvad: 'Mullvad account number',
	mysterium: 'Browser approval', nord: 'NordVPN router login token', pia: 'PIA password'
};
function vpnChoices() {
	const order = new Intl.Collator(document.documentElement.lang || undefined, { sensitivity: 'base', numeric: true });
	return Object.entries(vpnServices).sort((a, b) => order.compare(a[1], b[1]));
}
function serverChoice(server) {
	const provider = ['http', 'https'].includes(server.protocol) && /(?:^|\.)bringyour\.com$/i.test(server.host || '')
		? 'urnetwork' : (server.provider || '');
	const name = server.name || server.id;
	return [server.id, provider === 'urnetwork' && server.kind === 'proxy'
		? name.replace(/^URnetwork\s*[·:]\s*/i, '') + ' (Proxy)' : name,
		vpnServices[provider] || provider || server.core || server.kind || ''];
}
const pageNames = {
	vpn: 'VPN Login', proxy: 'Proxy Login', tor: 'TOR Login', groups: 'Group Lists',
	lists: 'Multi-Path Settings', network: 'Local Network', tailscale: 'Tailscale Network', system: 'System Settings'
};

// Use the router's selected LuCI language; unsupported phrases fall back to English.
function localLabel(text) {
	const language = (L.env && L.env.lang) || document.documentElement.lang || 'en';
	return locale.translate(text, language, typeof _ === 'function' ? _ : null);
}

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
			node.appendChild(child instanceof Node ? child : document.createTextNode(localLabel(String(child))));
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
	appendOptions(node, pairs);
	if (current != null && pairs.some(pair => String(pair[0]) === String(current))) node.value = current;
	return node;
}
function appendOptions(node, pairs) {
	const groups = new Map();
	for (const [value, title, groupName] of pairs) {
		const option = el('option', { value }, title);
		if (!groupName) { node.appendChild(option); continue; }
		if (!groups.has(groupName)) {
			const group = el('optgroup', { label: groupName });
			node.appendChild(group);
			groups.set(groupName, group);
		}
		groups.get(groupName).appendChild(option);
	}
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
function routingLink(screen) {
	return el('button', { type: 'button', class: 'bv-route-link',
		onclick: () => { screen.page = 'network'; screen.redraw(); } }, '(Choose routing)');
}
function section(title, ...children) { return el('section', {}, el('h3', {}, localLabel(title)), children); }
function detail(title, ...children) { return el('details', {}, el('summary', {}, localLabel(title)), children); }
function table(heads, rows, empty, className) {
	return el('div', { class: 'bv-scroll' }, el('table', { class: className },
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
	if (!reply || reply.ok === false) {
		const error = Error(reply && reply.error || 'The router did not complete the request.');
		if (Array.isArray(reply?.overlap)) error.overlap = reply.overlap;
		throw error;
	}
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
		// LuCI inserts the view under maincontent. A stylesheet nested in the returned
		// view can be ignored by browsers and themes, leaving a flat LuCI form.
		if (!document.getElementById('blankvpn-dashboard-style'))
			document.head.appendChild(el('link', { id: 'blankvpn-dashboard-style', rel: 'stylesheet',
				// LuCI can cache a previous package's CSS at the same path. A fresh
				// URL on page load keeps the UI in sync after an in-app upgrade.
				href: L.resource('blankvpn/dashboard.css') + '?v=' + Date.now() }));
		this.data = status;
		this.routerAddressPublic = false;
		this.statusGeneration = (this.statusGeneration || 0) + 1;
		this.write = L.hasViewPermission() === true;
		this.page = 'vpn';
		this.provider = 'mullvad';
		this.catalogs = {};
		this.accounts = {};
		this.ur = null;
		this.accountReads = new Map();
		this.ivpnContinuation = '';
		this.tests = {};
		this.testLatency = {};
		this.bulk = null;
		this.serverFilters = {};
		this.serverPages = {};
		this.working = false;
		this.banner = el('div', { class: 'bv-message', role: 'status', 'aria-live': 'polite' });
		try { this.appearance = window.localStorage.getItem('blankvpn-appearance') || 'system'; }
		catch (_) { this.appearance = 'system'; }
		if (!['system', 'day', 'night', 'lookout'].includes(this.appearance)) this.appearance = 'system';
		this.nav = el('nav', { class: 'bv-tabs', 'aria-label': 'Blank VPN & Proxy pages' });
		this.content = el('div', {});
		this.base = el('div', { class: 'blankvpn', 'data-appearance': this.appearance === 'lookout' ? 'system' : this.appearance },
			el('div', { class: 'bv-head' }, el('h2', {}, 'Blank VPN & Proxy ',
				this.routerAddress = el('span', { class: 'bv-router-address' }))),
			this.write && window.location.protocol === 'http:' && el('p', {}, 'Your LuCI session uses plain HTTP. Use HTTPS when entering account credentials or downloading private settings.'),
			this.nav, this.banner, this.content);
		this.redraw();
		this.showRouterAddress(this.localRouterAddress(), 'local');
		this.refreshRouterAddress();
		return this.base;
	},
	localRouterAddress: function() {
		for (const row of this.data.interfaces || []) {
			if (row.name !== 'lan') continue;
			for (const entry of row.addresses || []) {
				const address = String(entry).split('/')[0];
				if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(address)) return address;
			}
		}
		return '';
	},
	showRouterAddress: function(address, scope) {
		if (!this.routerAddress || !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(address || '')) return;
		this.routerAddress.textContent = '(' + address + ')';
		this.routerAddress.title = scope === 'public' ? 'Router WAN public IP' : 'Router local IP';
		this.routerAddressPublic = scope === 'public';
	},
	refreshRouterAddress: function() {
		this.api('router_address', {}).then(result => {
			this.showRouterAddress(result.address, result.scope);
		}).catch(() => { /* Keep the local address when WAN lookup is unavailable. */ });
	},
	redraw: function() {
		const d = this.data;
		this.labels = new Map([['', 'Unassigned'], ['direct', 'Direct'], ['blocked', 'Blocked']]);
		for (const server of d.servers || []) this.labels.set(server.id, server.name || server.id);
		for (const group of d.groups || []) this.labels.set(group.id, 'Group · ' + (group.name || group.id));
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
	notice: function(message, error, overlap) {
		this.banner.setAttribute('role', error ? 'alert' : 'status');
		this.banner.textContent = message;
		if (Array.isArray(overlap) && overlap.length) {
			this.banner.append(detail('Details',
				el('ul', {}, overlap.map(item => el('li', {},
					(item.list || 'This list') + ' entry ' + item.entry + ' overlaps ' +
					(item.otherList || 'another list') + ' entry ' + item.otherEntry + '.'))),
				overlap.length === 12 && el('p', {}, 'Showing the first 12 conflicts. Fix these entries and save again to check for more.')));
		}
	},
	api: function(name, args) { return transport.action(name, args || {}).then(checked); },
	work: async function(fn, refresh, success, applyConfirmed) {
		if (this.working) return;
		const generation = ++this.statusGeneration;
		this.working = true;
		this.base.setAttribute('aria-busy', 'true');
		this.base.inert = true;
		this.notice('Working…');
		try {
			const result = await fn();
			if (applyConfirmed && applyConfirmed(result)) {
				this.working = false;
				this.redraw();
				// Keep the saved row usable while the larger status snapshot loads.
				// Leave active form fields intact and discard replies predating another action.
				transport.status().then(checked).then(data => {
					if (this.statusGeneration === generation) {
						this.data = data;
					}
				}).catch(() => {}); // The router already confirmed the change.
			} else if (refresh) {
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
			this.notice(e.message || String(e), true, e.overlap);
		} finally {
			this.working = false;
			this.base.inert = false;
			this.base.removeAttribute('aria-busy');
		}
	},
	mutate: function(action, args, message) {
		let sent;
		return this.work(async () => {
			sent = typeof args === 'function' ? args() : args;
			try {
				return await this.api(action, sent);
			} catch (error) {
				if (action !== 'list_destination') throw error;
				// A long firewall reload can complete after the browser loses its reply.
				// Read saved state before allowing a second destination write.
				try {
					const current = checked(await transport.status());
					const row = (current.lists || []).find(item => item.id === sent.id);
					if (row && row.server === sent.server) return { ok: true, id: row.id, list: row };
				} catch (_) { /* Preserve the original operation error. */ }
				throw error;
			}
		}, true, message, result => this.applyConfirmedEdit(action, sent, result));
	},
	chinaUpdate: function() {
		return this.work(async () => {
			try { return await this.api('china_update', {}); }
			catch (error) {
				if (!/router dns cannot resolve|router cannot reach/i.test(error.message || '')) throw error;
				this.notice('Router download failed. Fetching the verified snapshot through this browser…');
				const base = 'https://api.github.com/repos/BlankNetworks/OPNSenseBlankVPN/';
				const get = async path => {
					const response = await fetch(base + path, { headers: { Accept: 'application/vnd.github+json' }, cache: 'no-store' });
					if (!response.ok || new URL(response.url).origin !== 'https://api.github.com')
						throw Error('GitHub did not return the OPNsense China snapshot.');
					return response.json();
				};
				const commit = (await get('commits/main')).sha;
				if (!/^[a-f0-9]{40}$/.test(commit || '')) throw Error('GitHub did not return a valid OPNsense commit.');
				const content = async name => {
					const file = await get('contents/data/china-rules/' + name + '?ref=' + commit);
					if (file.encoding !== 'base64' || typeof file.content !== 'string') throw Error('GitHub returned an unsupported China snapshot.');
					return file.content.replace(/\s/g, '');
				};
				try {
					const manifest = new TextDecoder().decode(Uint8Array.from(atob(await content('manifest.json')), c => c.charCodeAt(0)));
					const snapshot = await content('current.json.gz');
					return await this.api('china_import', { manifest, snapshot });
				} catch (browserError) {
					throw Error('Router DNS failed and the browser-assisted China update failed: ' + browserError.message);
				}
			}
		}, true, 'China Rules updated.');
	},
	youtubeUpdate: function() {
		return this.work(() => this.api('youtube_update', {}), true, 'YouTube rules updated.');
	},
	staticRulesUpdate: function(kind) {
		return this.work(() => this.api(kind + '_update', {}), true,
			(kind === 'apple' ? 'Apple' : 'Google') + ' rules updated.');
	},
	netflixUpdate: function() {
		return this.work(() => this.api('netflix_update', {}), true, 'Netflix rules updated.');
	},
	applyConfirmedEdit: function(action, sent, result) {
		let key, row, id = sent.id;
		if (action === 'server_edit') {
			key = 'servers';
			const existing = (this.data.servers || []).find(s => s.id === id);
			if (!existing) return false;
			row = Object.assign({}, existing, sent);
		} else if (action === 'group_save') {
			key = 'groups';
			id = result.id;
			if (!id) return false;
			const existing = (this.data.groups || []).find(g => g.id === id);
			row = Object.assign({ enabled: true }, existing, sent, { id: id });
		} else if (action === 'list_save' || action === 'list_destination' || action === 'china_update') {
			key = 'lists';
			row = result.list;
			if (!row || !row.id || (action === 'china_update' && !result.china)) return false;
			id = row.id;
		} else if (action === 'list_delete' || action === 'group_delete') {
			key = action === 'list_delete' ? 'lists' : 'groups';
		} else return false;
		const rows = [...(this.data[key] || [])], at = rows.findIndex(r => r.id === id);
		if (at >= 0) rows.splice(at, 1, ...(row ? [row] : []));
		else if (row) rows.push(row);
		this.data = Object.assign({}, this.data, { [key]: rows }, action === 'china_update' ? { china: result.china } : {});
		return true;
	},
	refresh: function() {
		return this.work(() => this.write ? this.api('inventory_refresh', {}) : Promise.resolve(), true, 'Status refreshed.');
	},
	remove: function(kind, item, action) {
		if (window.confirm('Remove ' + kind + ' “' + (item.name || item.id) + '”?'))
			this.mutate(action, { id: item.id }, 'Removed.');
	},
	choices: function(current, optional, targets) {
		const {servers, groups} = this.data;
		let cache = this.exitChoices;
		if (!cache || cache.servers !== servers || cache.groups !== groups) {
			const order = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
			const exits = [];
			for (const s of servers || []) {
				const [id, name, group] = serverChoice(s);
				exits.push({ id, name, group, enabled:s.enabled });
			}
			for (const g of groups || []) {
				exits.push({ id:g.id, name:'Group · ' + (g.name || g.id), group:'Server groups', enabled:g.enabled });
			}
			exits.sort((a, b) => order.compare(a.group, b.group) || order.compare(a.name, b.name));
			const available = [], disabled = new Map();
			for (const exit of exits) {
				if (exit.enabled === false) disabled.set(exit.id, exit.name);
				else available.push([exit.id, exit.name, exit.group]);
			}
			cache = this.exitChoices = { servers, groups, available, disabled, ids:new Set(available.map(pair => pair[0])) };
		}
		const choices = optional ? [['', optional], ...cache.available] : [...cache.available];
		if (targets) choices.push(['direct', 'Direct'], ['blocked', 'Blocked']);
		if (current && !cache.ids.has(current) && !(targets && (current === 'direct' || current === 'blocked'))) {
			choices.push([current, cache.disabled.get(current) || current + ' (unavailable)']);
		}
		return choices;
	},
	labelFor: function(id) {
		return this.labels.get(id || '') || id;
	},
	vpnPage: function() {
		const provider = select(vpnChoices(), this.provider);
		provider.onchange = () => { this.ivpnContinuation = ''; this.provider = provider.value; this.redraw(); };
		const key = this.provider;
		const parts = [];
		if (this.write) {
			const service = section('VPN Service', field('VPN service', provider),
				loginFields[key] && this.providerAccount(key),
				key === 'urnetwork' && el('div', { class: 'bv-provider-body' },
					el('h4', {}, 'URnetwork router setup'),
					el('p', {}, 'Save your API key, choose a location and connection, then add it to VPN Servers or Proxies. Hosted connections share your account’s limit; the free app VPN is separate from hosted WireGuard.'),
					el('p', {}, 'Hosted WireGuard and HTTPS connections do not include the native app’s post-quantum encryption.'),
					this.urPanel()),
				key === 'ivpn' && el('p', {}, 'IVPN account sign-in adds a WireGuard tunnel. IVPN rotates app WireGuard keys; Blank VPN does not yet renew this key automatically. For a long-running router connection, import a current IVPN OpenVPN profile below.'));
			service.querySelector('h3').append(routingLink(this));
			parts.push(service);
			if (key === 'urnetwork') parts.push(this.urHostPanel());
			parts.push(el('details', { class: 'bv-panel-disclosure' },
				el('summary', {}, 'Add from a VPN configuration'), this.importVPN(key)));
			parts.push(this.manualOpenVPN(key));
			parts.push(this.attachVPN(key));
		}
		parts.push(this.serverTable('vpn'));
		return el('div', {}, parts);
	},
	providerAccount: function(key) {
		if (Object.prototype.hasOwnProperty.call(this.accounts, key)) return this.providerPanel(key);
		const slot = el('div', { class: 'bv-provider-body' }, el('p', { role: 'status' }, 'Checking saved login…'));
		if (!this.accountReads.has(key)) {
			const read = this.api('provider_status', { provider: key }).then(reply => {
				this.accounts[key] = reply;
			}, () => { this.accounts[key] = {}; }).finally(() => this.accountReads.delete(key));
			this.accountReads.set(key, read);
		}
		this.accountReads.get(key).then(() => {
			if (slot.isConnected) slot.replaceWith(this.providerPanel(key));
		});
		return slot;
	},
	providerPanel: function(key) {
		const secret = input('', { type: 'password', required: true });
		const user = input('');
		const otp = input('', { inputmode: 'numeric', autocomplete: 'one-time-code' });
		const auth = this.accounts[key] || {};
		const continuation = key === 'ivpn' && auth.challenge === 'totp' && this.ivpnContinuation;
		const parts = [];
		const secure = window.location.protocol !== 'http:';
		if (!secure) {
			const url = new URL(window.location.href); url.protocol = 'https:';
			return el('div', { class: 'bv-provider-body' }, el('p', {}, 'Sign in to your VPN account over HTTPS. ',
				el('a', { href: url.href }, 'Open LuCI over HTTPS')));
		}
		if (auth.message) parts.push(el('p', { role: 'status' }, auth.message));
		const login = () => this.work(async () => {
			const args = { provider: key };
			if (key !== 'mysterium') args.secret = continuation || nonempty(secret, 'Enter the provider credential.');
			if (key === 'pia') args.username = nonempty(user, 'Enter your PIA username.');
			if (key === 'ivpn' && otp.value.trim()) args.confirmation = otp.value.trim();
			const r = await this.api('provider_login', args).finally(() => { secret.value = ''; otp.value = ''; });
			this.accounts[key] = r;
			if (key === 'ivpn') this.ivpnContinuation = r.challenge === 'totp' ? args.secret : '';
			return r;
		}, true, r => r.authenticated ? 'Signed in.' : r.message || 'Provider sign-in started.');
		if (auth.authenticated) {
			parts.push(el('p', {}, 'Signed in to ' + vpnServices[key] + '.'),
				button('Sign out', () => this.work(async () => {
					await this.api('provider_logout', { provider: key }); this.accounts[key] = { authenticated: false }; delete this.catalogs[key];
				}, true, 'Signed out.')));
		} else {
			const inputs = [];
			if (key === 'pia') inputs.push(field('PIA username', user));
			if (key !== 'mysterium' && !continuation) inputs.push(field(loginFields[key], secret));
			if (key === 'ivpn' && auth.challenge === 'totp') {
				otp.required = true; otp.pattern = '[0-9]{6}';
				inputs.push(field('Six-digit authenticator code', otp));
			}
			if (key === 'mysterium') parts.push(el('p', {},
				el('a', { href: 'https://app.mysteriumvpn.com/login', target: '_blank', rel: 'noopener noreferrer' },
					'Sign in to Mysterium'), ' in your browser, then approve this router in that browser.'));
			if (!auth.pending) parts.push(form(login, key === 'mysterium' ? 'Start router approval' : 'Sign in', grid(inputs)));
			if (auth.pending && auth.url && key === 'mysterium') {
				try {
					const target = new URL(auth.url);
					if (target.origin === 'https://app.mysteriumvpn.com' && target.pathname === '/oauth/authorize') parts.push(el('a', { href: target.href, target: '_blank', rel: 'noreferrer noopener' }, 'Approve router access'));
				} catch (_) { /* Provider returned an unusable approval URL. */ }
				parts.push(button('Check approval', () => this.work(async () => {
					this.accounts[key] = await this.api('provider_poll', { provider: key });
				}, true, () => this.accounts[key].authenticated ? 'Signed in.' : 'Awaiting approval.')));
			}
			parts.push(actions(button('Check saved login', () => this.work(async () => {
				this.accounts[key] = await this.api('provider_status', { provider: key });
			}, true, () => this.accounts[key].authenticated ? 'Saved login available.' : 'No active login.'))));
		}
		if (!auth.authenticated) {
			const panel = el('div', { class: 'bv-provider-body' }, parts);
			if (key === 'mysterium' && auth.pending) {
				// Poll only while the visible approval belongs to this page. The manual check stays available.
				const poll = async () => {
					if (!panel.isConnected) return;
					if (!document.hidden && !this.working) {
						try {
							const response = await this.api('provider_poll', { provider: key });
							if (!panel.isConnected) return;
							if (!response.pending) {
								this.accounts[key] = response;
								panel.replaceWith(this.providerPanel(key));
								return;
							}
						} catch (_) { /* Retry pending approval while this panel is visible. */ }
					}
					window.setTimeout(poll, 5000);
				};
				window.setTimeout(poll, 5000);
			}
			return panel;
		}
		const country = input('', { maxlength: 2, placeholder: 'Optional country code, e.g. CA' });
		const ipType = select([['hosting', 'Hosting'], ['residential', 'Residential']], 'hosting');
		const catalog = this.catalogs[key] || {};
		country.value = catalog.country || '';
		ipType.value = catalog.ipType || 'hosting';
		parts.push(grid(['mullvad', 'ivpn', 'nord'].includes(key) && field('Country filter', country), key === 'mysterium' && field('IP type', ipType)),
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
		return el('div', { class: 'bv-provider-body' }, parts);
	},
	importVPN: function(provider) {
		const ovpn = ['openvpn', 'express', 'vypr'].includes(provider);
		const type = select(ovpn ? [['openvpn', 'OpenVPN']] : [['wireguard', 'WireGuard'], ['openvpn', 'OpenVPN']], ovpn ? 'openvpn' : 'wireguard');
		const account = provider === 'openvpn' ? select(vpnChoices(), 'openvpn') : null;
		const selectedProvider = () => account ? account.value : provider;
		const name = input('', { required: true, maxlength: 80 });
		const destination = select([['', 'Add a new tunnel']], '');
		const config = area('', 6); config.required = true;
		const username = input(''), password = input('', { type: 'password' }), dns = input('');
		const ov = grid(field('OpenVPN username (if required)', username), field('OpenVPN password', password));
		const update = () => {
			const imports = (this.data.servers || []).filter(s => s.kind === 'vpn' && s.provider === selectedProvider() && s.type === type.value && !s.location);
			destination.replaceChildren(el('option', { value: '' }, 'Add a new tunnel'), ...imports.map(s => el('option', { value: s.id }, 'Replace ' + s.name)));
			ov.hidden = type.value !== 'openvpn';
			name.required = true;
		};
		type.onchange = update;
		if (account) account.onchange = update;
		destination.onchange = () => { name.required = !destination.value; };
		update();
		const upload = fileToArea(config, '.conf,.ovpn,.txt', 1024 * 1024, err => this.notice(err.message, true));
		return el('div', { class: 'bv-import-body' },
			provider === 'ivpn' && el('p', {}, 'IVPN OpenVPN: download a current .ovpn profile from IVPN. Use your case-sensitive IVPN Account ID as the username and any nonempty VPN password. If the profile has no DNS, 10.0.254.1 is used.'),
			provider === 'urnetwork' && el('p', {}, 'You can also download a WireGuard configuration from URnetwork Proxies and import it here.'),
			provider === 'proton' && el('p', {}, 'Sign in on the Proton website and generate a separate WireGuard configuration for each server. To change a saved tunnel, choose it under Import into. ',
				el('a', { href: 'https://account.protonvpn.com/downloads', rel: 'noreferrer noopener', target: '_blank' }, 'Open Proton downloads')),
			form(() => this.mutate('vpn_import', () => {
				const args = {
					provider: selectedProvider(), name: destination.value ? name.value.trim() : nonempty(name, 'Enter a tunnel name.'), type: type.value,
					config: nonempty(config, 'Choose a file or paste a configuration.'), dns: dns.value.trim()
				};
				if (destination.value) args.id = destination.value;
				if (type.value === 'openvpn') { args.username = username.value; args.password = password.value; }
				return args;
			}, 'VPN configuration imported.'), 'Import VPN', grid(account && field('Profile provider', account), field('Type', type), field('Import into', destination), field('Tunnel name', name),
				field('DNS override (optional)', dns), field('Configuration file', upload), field('Configuration', config, true)), ov));
	},
	manualOpenVPN: function(provider) {
		const account = provider === 'openvpn' ? select(vpnChoices(), 'openvpn') : null;
		const name = input('', { required: true }), host = input('', { required: true }), port = input(1194, { required: true, type: 'number', min: 1, max: 65535 });
		const proto = select([['udp', 'UDP'], ['tcp', 'TCP']], 'udp'), dns = input(provider === 'ivpn' ? '10.0.254.1' : '', { required: true });
		const username = input(''), password = input('', { type: 'password' }), ca = area(''), cert = area(''), key = area('');
		ca.required = true;
		const tlsKey = area(''), tlsMode = select([['', 'None'], ['auth', 'tls-auth'], ['crypt', 'tls-crypt'], ['crypt-v2', 'tls-crypt-v2']], '');
		const verify = input(''), auth = input(''), cipher = input(''), dataCiphers = input('');
		return detail('Set up OpenVPN manually', form(() => this.mutate('vpn_import', () => ({
			name: name.value.trim(), provider: account ? account.value : provider, type: 'openvpn', manual: {
				host: host.value.trim(), port: Number(port.value),
				proto: proto.value, dns: dns.value.trim(), ca: ca.value.trim(), username: username.value, password: password.value,
				cert: cert.value.trim(), key: key.value.trim(), tlsKey: tlsKey.value.trim(), tlsMode: tlsMode.value,
				verify: verify.value.trim(), auth: auth.value.trim(), cipher: cipher.value.trim(), dataCiphers: dataCiphers.value.trim()
			}
		}), 'OpenVPN server saved.'), 'Add OpenVPN server', grid(account && field('Profile provider', account), field('Tunnel name', name), field('Hostname or IP', host),
			field('Port', port), field('Transport', proto), field('VPN DNS resolver (IPv4)', dns),
			field('CA certificate (PEM)', ca, true), field('Username', username), field('Password', password)),
			detail('Certificates and advanced options', grid(field('Client certificate (PEM)', cert, true),
				field('Client private key (PEM)', key, true), field('TLS key mode', tlsMode), field('TLS key', tlsKey, true),
				field('Server certificate name', verify), field('Digest', auth), field('Fallback cipher', cipher), field('Data ciphers', dataCiphers)))));
	},
	attachVPN: function(provider) {
		const name = input('', { required: true }), device = input('', { required: true, placeholder: 'wg0 or tun0' }), dns = input('', { required: true });
		return detail('Use an existing VPN interface', form(() => this.mutate('vpn_attach', () =>
			({ provider, name: name.value.trim(), device: device.value.trim(), dns: dns.value.trim() }), 'VPN interface added.'),
			'Add interface', grid(field('Tunnel name', name), field('Linux interface', device), field('VPN DNS resolver (IPv4)', dns))));
	},
	proxyPage: function() {
		const panels = [el('div', { class: 'bv-page-heading' }, el('h3', {}, 'Proxies'), routingLink(this))];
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
			const subscriptionTunnel = this.data.subscription_tunnel || { enabled: false, id: '' };
			const tunnelChoices = (this.data.servers || []).filter(s => s.enabled !== false &&
				(s.kind === 'vpn' || s.kind === 'proxy')).map(serverChoice);
			const tunnelOrder = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
			tunnelChoices.sort((a, b) => tunnelOrder.compare(a[2], b[2]) || tunnelOrder.compare(a[1], b[1]));
			if (subscriptionTunnel.id && !tunnelChoices.some(([id]) => id === subscriptionTunnel.id))
				tunnelChoices.push([subscriptionTunnel.id, 'Saved tunnel unavailable']);
			const tunnel = select([['', 'Choose a saved tunnel'], ...tunnelChoices], subscriptionTunnel.id);
			const tunnelEnabled = check(subscriptionTunnel.enabled);
			panels.push(section('Subscribe through tunnel', form(() => this.mutate('proxy_subscription_tunnel', () => {
				if (tunnelEnabled.checked && !tunnel.value) throw new Error('Choose a saved VPN or proxy tunnel.');
				return { enabled: tunnelEnabled.checked, id: tunnel.value };
			}, 'Subscription tunnel saved.'), 'Save', field('Saved VPN or proxy tunnel', tunnel),
				checkLabel('Enable', tunnelEnabled),
				el('p', {}, 'Only subscription downloads use this tunnel. If it is unavailable, refresh fails and saved servers stay available. Device routing is unchanged.'))));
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
	urPanel: function() {
		if (this.ur === null) {
			this.ur = { loading: true, authenticated: false, locations: [], proxies: [] };
			this.api('urnetwork_status', {}).then(result => {
				this.ur = Object.assign(this.ur, result, { loading: false });
				if (this.page === 'vpn' && this.provider === 'urnetwork') this.redraw();
			}).catch(error => { this.ur.loading = false; this.ur.error = error.message; if (this.page === 'vpn' && this.provider === 'urnetwork') this.redraw(); });
		}
		const state = this.ur;
		const parts = [el('p', {}, 'Get an API key from your URnetwork account. Saved tunnels appear in VPN Servers and saved proxies in Proxy Servers.'),
			el('p', { role: 'status' }, state.loading ? 'Checking saved URnetwork key…' : state.error ||
				(state.authenticated ? 'API key saved on this router.' : 'Save an API key to choose a location.')),
			el('p', {}, el('a', { href: 'https://ur.io/app/proxies', rel: 'noreferrer noopener', target: '_blank' }, 'Manage URnetwork proxies'))];
		if (!state.loading && !state.authenticated) {
			const key = input('', { type: 'password', required: true });
			parts.push(form(() => this.work(async () => {
				const result = await this.api('urnetwork_login', { key: key.value.trim() });
				key.value = ''; this.ur = Object.assign(this.ur, result, { error: '' });
			}, true, 'URnetwork API key saved.'), 'Save API key', field('URnetwork API key', key)));
		}
		if (state.authenticated) {
			if (!state.connectionsLoaded && !state.connectionsLoading) {
				state.connectionsLoading = true;
				this.api('urnetwork_proxies', {}).then(result => {
					Object.assign(this.ur, result, { connectionsLoaded: true, connectionsLoading: false, error: '' });
					if (this.page === 'vpn' && this.provider === 'urnetwork') this.redraw();
				}).catch(error => { this.ur.error = error.message; this.ur.connectionsLoading = false; });
			}
			parts.push(actions(button('Remove saved API key', () => this.work(async () => {
				this.ur = Object.assign(this.ur, await this.api('urnetwork_logout', {}), { proxies: [], connectionsLoaded: false });
			}, true, 'Saved API key removed. Imported proxy routes remain.'))));
			const query = input('', { maxlength: 64, placeholder: 'Canada' });
			const newName = input(state.newName || 'Best Available', { maxlength: 64, required: true });
			newName.oninput = () => { state.newName = newName.value; state.userNameEdited = true; };
			const nameField = field('New connection name', newName);
			const location = select([['best', 'Best Available'], ...(state.locations || []).map(item => [item.id,
				item.name + ' (' + item.type + ', ' + item.providers + ' providers)'])], state.selectedLocation || 'best');
			location.onchange = () => {
				state.selectedLocation = location.value;
				if (!state.userNameEdited) newName.value = state.newName = location.selectedOptions[0].textContent.split(' (')[0];
			};
			const existingRows = state.proxies || [];
			const canNew = state.pro || !(state.hostedCount ?? existingRows.length);
			const connection = select([['new', 'Create new connection'],
				...existingRows.map(item => [item.id, item.name])],
				state.selectedConnection || (!canNew && existingRows[0]?.id));
			const existingField = field('Use connection', connection);
			existingField.hidden = !existingRows.length;
			const mode = select([['auto', 'Auto'], ['quality', 'Web'], ['speed', 'Streaming']], state.selectedMode || 'auto');
			mode.onchange = () => { state.selectedMode = mode.value; };
			const modeField = field('Connection mode', mode);
			const proxyType = select([['https', 'HTTPS'], ['socks5', 'SOCKS5']], state.proxyType || 'https');
			proxyType.onchange = () => { state.proxyType = proxyType.value; };
			const capability = el('p', { class: 'bv-help' });
			const proxyChoice = el('div', {}, grid(field('Proxy type', proxyType)),
				actions(button('Save proxy', () => {
					const args = connection.value === 'new' ? {
						location: location.value, mode: mode.value,
						name: newName.value.trim(),
						protocol: proxyType.value
					} : { id: connection.value, protocol: proxyType.value };
					this.mutate(connection.value === 'new' ? 'urnetwork_create' : 'urnetwork_import', args,
						'URnetwork proxy added.').then(result => { if (result) { state.connectionsLoaded = false; this.redraw(); } });
				}, true)));
			proxyChoice.hidden = !state.proxyExpanded;
			const vpnButton = button('Add to VPN Servers', () => {
				const args = connection.value === 'new' ? {
					location: location.value, mode: mode.value,
					name: newName.value.trim()
				} : { existing: connection.value };
				this.mutate('urnetwork_tunnel', args, 'URnetwork VPN tunnel added.').then(result => {
					if (result) { state.connectionsLoaded = false; this.redraw(); }
				});
			}, true);
			const proxyButton = button('Add to Proxies', () => {
				state.proxyExpanded = true; proxyChoice.hidden = false;
			}, true);
			const updateChoice = () => {
				state.selectedConnection = connection.value;
				const row = existingRows.find(item => item.id === connection.value);
				vpnButton.disabled = row ? !row.wireguard : !canNew || !state.pro;
				proxyButton.disabled = connection.value === 'new' && !canNew;
				mode.disabled = connection.value !== 'new';
				modeField.hidden = connection.value !== 'new';
				nameField.hidden = connection.value !== 'new';
				location.disabled = connection.value !== 'new';
				proxyType.querySelector('option[value="socks5"]').disabled = row ? !row.socks5 : !state.pro;
				if (proxyType.selectedOptions[0].disabled) proxyType.value = 'https';
				capability.textContent = row ? (row.wireguard ?
					'This connection can be added to VPN Servers or Proxies. A new WireGuard config can retire the previous config after 30 days.' :
					'This connection is HTTPS-only. Hosted WireGuard needs a new connection; remove this one in URnetwork or upgrade your plan.') :
					(connection.value === 'new' ? (canNew ? (state.pro ?
						'A new hosted connection uses one URnetwork account slot.' :
						'Free plan: add one hosted HTTPS proxy. New WireGuard and SOCKS5 connections require UR Pro; the free app VPN is separate.') :
						'This free account already has one hosted connection. Remove it manually in URnetwork or upgrade before adding a connection in the selected city.') :
						'This account has reached its hosted connection limit.');
				proxyChoice.hidden = true; state.proxyExpanded = false;
			};
			connection.onchange = updateChoice;
			updateChoice();
			parts.push(el('div', { class: 'bv-ur-search-row' }, field('Enter country or city', query),
				button('Find locations', () => this.work(async () => {
					this.ur.locations = (await this.api('urnetwork_locations', { query: query.value.trim() })).locations || [];
					const search = query.value.trim().toLowerCase();
					const first = this.ur.locations.find(item => item.type === 'city' &&
						(item.city || item.name).toLowerCase() === search) || this.ur.locations[0];
					this.ur.selectedLocation = search && first ? first.id : 'best';
					if (!this.ur.userNameEdited) this.ur.newName = search && first ? first.name : 'Best Available';
					this.ur.selectedConnection = 'new';
				}, true, () => this.ur.locations.length + ' locations available.'))),
				nameField, field('Location', location), existingField, modeField,
				button('Refresh connections', () => this.work(async () => {
					Object.assign(this.ur, await this.api('urnetwork_proxies', {}), { connectionsLoaded: true, error: '' });
				}, true, 'URnetwork connections loaded.')),
				capability, actions(vpnButton, proxyButton),
				proxyChoice,
				el('p', { class: 'bv-help' }, 'Best Available chooses a nearby provider. Hosted connections use Strong Anonymization. They do not include the native app’s post-quantum encryption.'));
		} else {
			parts.push(el('p', {}, 'Save your API key to add a hosted VPN tunnel or proxy.'));
		}
		return section('Account and connections', el('div', { class: 'bv-ur-flow' }, parts));
	},
	urHostPanel: function() {
		if (!this.urHost) {
			this.urHost = { loading: true };
			this.api('urnetwork_host_status', {}).then(result => {
				this.urHost = result;
				if (this.page === 'vpn' && this.provider === 'urnetwork') this.redraw();
			}).catch(error => {
				this.urHost = { supported: false, reason: error.message };
				if (this.page === 'vpn' && this.provider === 'urnetwork') this.redraw();
			});
		}
		const host = this.urHost;
		const run = (action, args, message) => this.work(async () => {
			this.urHost = await this.api(action, args);
		}, false, message).then(() => this.redraw());
		const body = [el('p', {}, 'Host a URnetwork provider on this router. Hosting uses a separate authorization code from the connection API key and shares this router’s internet connection with URnetwork users.'),
			el('p', { role: 'status' }, host.loading ? 'Checking host…' : host.reason ||
				(host.enabled ? (host.connected ? 'Hosting and connected.' : 'Host enabled; waiting for network connection.') :
				(host.signed_in ? 'Host signed in; hosting is off.' : 'Host is off.'))),
			el('p', { class: 'bv-help' }, 'Linux x86-64 and ARM64 are supported. Identity stays in router storage across restarts. The host service restarts on failure and starts on boot. Automatic router port mapping is disabled.')];
		if (host.supported) {
			if (!host.installed) body.push(actions(button('Install verified provider', () => run('urnetwork_host_install', {}, 'URnetwork host binary installed.'))));
			if (host.installed && !host.signed_in) {
				const code = input('', { type: 'password', required: true, autocomplete: 'off' });
				body.push(form(() => run('urnetwork_host_login', { code: code.value.trim() }, 'URnetwork host signed in.'),
					'Sign in host', field('Host authorization code', code)),
					el('p', { class: 'bv-help' }, 'Get a provider authorization code from your URnetwork account. The connection API key above is different.'));
			}
			if (host.signed_in) body.push(actions(button(host.enabled ? 'Disable hosting' : 'Enable hosting',
				() => run(host.enabled ? 'urnetwork_host_stop' : 'urnetwork_host_start', {},
					host.enabled ? 'URnetwork hosting disabled.' : 'URnetwork hosting enabled.'))));
			body.push(actions(button('Refresh host status', () => run('urnetwork_host_status', {}, 'Host status refreshed.'))));
		}
		return detail('Host a URnetwork node', body);
	},
	corePanel: function() {
		const body = el('div', {});
		return detail('Proxy cores', el('p', { class: 'bv-help' },
			'Mihomo, Xray, sing-box and tun2socks update with the Blank VPN package. Check and install a newer release without downloading another .run file.'),
			actions(button('Check installed cores', () => this.work(async () => {
			const result = await this.api('proxy_cores', {});
			body.replaceChildren(table(['Core', 'Installation', 'Version'], (result.cores || []).map(c =>
				[c.name, c.installed ? 'Installed' : 'Unavailable', c.version || '—'])));
		}, false, 'Core status refreshed.')),
			button('Update app & cores', () => { this.page = 'system'; this.notice(''); this.redraw(); })), body);
	},
	torPage: function() {
		const saved = (this.data.servers || []).find(server => server.kind === 'tor') || {};
		const name = input(saved.name || 'Tor', { required: true, maxlength: 80 });
		const countries = [['', 'Automatic (recommended)'], ['AT', 'Austria'], ['BE', 'Belgium'],
			['CA', 'Canada'], ['CH', 'Switzerland'], ['DE', 'Germany'], ['DK', 'Denmark'],
			['FI', 'Finland'], ['FR', 'France'], ['GB', 'United Kingdom'], ['IE', 'Ireland'],
			['IS', 'Iceland'], ['IT', 'Italy'], ['JP', 'Japan'], ['NL', 'Netherlands'],
			['NO', 'Norway'], ['SE', 'Sweden'], ['SG', 'Singapore'], ['US', 'United States']];
		const savedCountry = (saved.country || '').toUpperCase();
		if (savedCountry && !countries.some(([code]) => code === savedCountry))
			countries.push([savedCountry, savedCountry + ' (saved)']);
		const country = select(countries, savedCountry);
		const enabled = check(Boolean(saved.id) && saved.enabled !== false);
		const status = el('p', { role: 'status', 'aria-live': 'polite' });
		const checkStatus = el('p', { role: 'status', 'aria-live': 'polite' });
		const lanStatus = el('p', { role: 'status' });
		const tailStatus = el('p', { role: 'status' });
		const lanHost = input('', { readonly: true, 'aria-label': 'Local Wi-Fi SOCKS5 host' });
		const lanPort = input('', { readonly: true, 'aria-label': 'Local Wi-Fi SOCKS5 port' });
		const tailHost = input('', { readonly: true, 'aria-label': 'Tailscale SOCKS5 host' });
		const tailPort = input('', { readonly: true, 'aria-label': 'Tailscale SOCKS5 port' });
		const panels = [];
		const showStatus = r => {
			status.textContent = enabled.checked ?
				'Bootstrap: ' + (r.bootstrap == null ? 'Unknown' : r.bootstrap + '%') + ' · ' +
				(r.ready ? 'Ready' : 'Connecting or unavailable') : 'Tor is disabled.';
			lanHost.value = enabled.checked ? (r.lan_host || '') : '';
			lanPort.value = enabled.checked && r.lan_host ? String(r.lan_port || 9050) : '';
			lanStatus.textContent = lanHost.value ? 'Available on this router’s LAN Wi-Fi.' : 'Local Wi-Fi SOCKS5 access is unavailable.';
			tailHost.value = enabled.checked ? (r.tailnet?.host || '') : '';
			tailPort.value = tailHost.value ? String(r.tailnet?.port || 19050) : '';
			tailStatus.textContent = enabled.checked ? (r.tailnet?.message || 'Tailscale is not installed.') : 'Tor access is disabled.';
		};
		const refresh = async (checkExit) => {
			const r = await this.api('proxy_tor_status', {});
			this.torStatus = r;
			showStatus(r);
			if (checkExit && enabled.checked && r.ready && saved.id) {
				const result = await this.api('server_test', { id: saved.id });
				checkStatus.textContent = result.is_tor ?
					'Tor exit confirmed' + (result.exit_ip ? ' · ' + result.exit_ip : '') :
					'Tor exit unconfirmed.';
			}
		};
		const test = button('Check Connection', () => this.work(() => refresh(true), false, 'Tor connection checked.'));
		const reload = button('Refresh status', () => this.work(() => refresh(false), false, 'Tor status refreshed.'));
		test.disabled = !enabled.checked;
		if (this.write) enabled.onchange = async () => {
			this.torStatus = null;
			const result = await this.mutate('proxy_tor', {
				name: saved.name || 'Tor', country: country.value,
				enabled: enabled.checked
			}, enabled.checked ? 'Tor enabled for LAN and Tailscale.' : 'Tor routing and SOCKS access disabled.');
			if (!result) enabled.checked = Boolean(saved.id) && saved.enabled !== false;
		};
		const save = this.write && button('Save', () => {
			this.torStatus = null;
			return this.mutate('proxy_tor', () => ({
				name: name.value.trim(), country: country.value.trim().toUpperCase(),
				enabled: enabled.checked
			}), 'Tor settings saved.');
		});
		panels.push(section('TOR Login', status, this.write && checkLabel('Enable TOR', enabled),
			el('p', { class: 'bv-help' }, 'One switch controls Tor routes and SOCKS5 access on this router’s LAN and Tailscale network. Disabling it closes both SOCKS5 paths.'),
			this.write && field('Exit country preference', country),
			this.write && actions(save, test, reload), checkStatus,
			el('p', { class: 'bv-help' }, 'Automatic lets Tor choose each circuit. A country narrows exit selection for new connections and may reduce reliability and anonymity. Tor routes TCP only; UDP is blocked.')));
		panels.push(section('Tor SOCKS5 access',
			el('p', {}, 'Use the host and port for your current network in a SOCKS5-capable app. Send hostname lookups through the proxy for onion sites. No username or password is required.'),
			el('div', { class: 'bv-tor-endpoints' },
				section('Local Wi-Fi', lanStatus, grid(field('SOCKS5 host', lanHost), field('Port', lanPort)),
					el('p', {}, 'Use on this router’s LAN Wi-Fi. Turn Tailscale off when testing this path.')),
				section('Tailscale', tailStatus, grid(field('SOCKS5 host', tailHost), field('Port', tailPort)),
					el('p', {}, 'Use from an authorized Tailscale device. Access stays within your tailnet.'))),
			el('p', {}, 'Apps running on this router only: use SOCKS5 127.0.0.1:9050.')));
		if (this.data.relay) panels.push(this.relayPanel(this.data.relay));
		panels.push(this.torUpdatePanel());
		if (this.torStatus) showStatus(this.torStatus);
		else Promise.resolve().then(() => refresh(false)).catch(error => { status.textContent = error.message || 'Tor status unavailable.'; });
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
	torUpdatePanel: function() {
		let tor = this.data.tor_update || {};
		const body = el('div', {}), panel = section('Tor updates', body);
		let polling = false;
		const active = () => ['queued', 'checking', 'installing'].includes(tor.stage);
		const status = async () => {
			tor = await this.api('tor_update_status', {});
			this.data.tor_update = tor;
			draw();
		};
		const watch = () => {
			if (polling || !active() || !this.write) return;
			polling = true;
			const check = async () => {
				if (!panel.isConnected || this.page !== 'tor') { polling = false; return; }
				try { await status(); } catch (_) { /* Keep the last update state during a LuCI restart. */ }
				if (active()) window.setTimeout(check, 5000);
				else polling = false;
			};
			window.setTimeout(check, 5000);
		};
		const draw = () => {
			const rows = Object.entries(tor.installed || {}).map(([name, version]) => [name, version]);
			const nodes = [el('p', { class: 'bv-help' }, 'Native Tor components come from this router’s configured iStoreOS feeds. Updating briefly interrupts Tor routes and SOCKS access.'),
				el('p', { role: 'status' }, tor.message || 'Check the feed for native Tor updates.')];
			if (rows.length) nodes.push(table(['Package', 'Installed'], rows));
			if (this.write && !active()) {
				nodes.push(button('Check for updates', () => this.work(async () => {
					tor = await this.api('tor_update_check', {});
					this.data.tor_update = tor; draw();
				}, false, 'Tor package check completed.')));
				if (tor.available && (tor.packages || []).length) nodes.push(button('Install Tor update', () => {
					if (!window.confirm('Upgrade ' + tor.packages.join(', ') + ' from the configured iStoreOS feeds?')) return;
					this.work(async () => { tor = await this.api('tor_update_install', {}); this.data.tor_update = tor; draw(); }, false, 'Tor upgrade requested.');
				}, true));
			}
			if (this.write && tor.stage && tor.stage !== 'idle') nodes.push(button('Refresh update status', () => this.work(status, false, 'Tor update status refreshed.')));
			body.replaceChildren(...nodes);
			watch();
		};
		draw();
		return panel;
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
				this.testLatency[s.id] = result.reachable === false ? Infinity : Number.isFinite(result.latency_ms) ? result.latency_ms : Infinity;
				return result.reachable !== false;
			} catch (e) {
				this.tests[s.id] = (kind === 'proxy' ? 'Error · ' : 'Fail · ') + (e.message || 'Test unavailable.');
				this.testLatency[s.id] = Infinity;
				throw e;
			} finally { redraw(); }
		};
		const removeSelected = () => {
			if (!selected.size || !window.confirm('Remove all ' + selected.size + ' selected servers?')) return;
			this.mutate('server_delete_many', { ids: [...selected] }, 'Selected servers removed.');
		};
		const start = async sort => {
			if (this.bulk || this.working) return;
			const rows = (this.data.servers || []).filter(s => s.kind === kind);
			if (!rows.length) return;
			const job = { cancel: false, kind, sort };
			this.bulk = job; let tested = 0, passed = 0, failed = 0, unverified = 0;
			ordered = false;
			redraw();
			try {
				let next = 0;
				const worker = async () => {
					while (!job.cancel) {
						const row = rows[next++];
						if (!row) return;
						try { if (await runTest(row)) passed++; else failed++; }
						catch (error) {
							unverified++;
							this.tests[row.id] = (kind === 'proxy' ? 'Error · ' : 'Fail · ') +
								(error.message || 'Test unavailable.');
							this.testLatency[row.id] = Infinity;
						} finally {
							tested++;
							count.textContent = 'Testing ' + tested + ' of ' + rows.length + '…';
							redraw();
						}
					}
				};
				await Promise.all(Array.from({ length: Math.min(4, rows.length) }, worker));
				if (sort && !job.cancel) { ordered = true; pager[kind] = 0; }
				count.textContent = (job.cancel ? 'Stopped after ' : sort ? 'Sorted ' : 'Tested ') +
					tested + ' of ' + rows.length + ' servers. ' + passed + ' passed · ' + failed + ' failed' +
					(unverified ? ' · ' + unverified + ' unverified' : '') + '.' +
					(job.cancel ? '' : sort ? ' Lowest latency first; failed tests last.' : ' Order unchanged.');
			} finally { this.bulk = null; redraw(); }
		};
		const redraw = () => {
			const q = filter.value.toLowerCase().trim();
			const allKind = (this.data.servers || []).filter(s => s.kind === kind);
			const servers = allKind.filter(s =>
				[s.name, s.host, s.provider, s.type, s.protocol, s.id].join(' ').toLowerCase().includes(q));
			if (ordered) servers.sort((a, b) => (this.testLatency[a.id] ?? Infinity) - (this.testLatency[b.id] ?? Infinity) ||
				(a.name || a.id).localeCompare(b.name || b.id));
			matching = servers;
			const bulkButton = sort => {
				const active = this.bulk?.kind === kind && this.bulk.sort === sort;
				const control = button((active ? 'Stop ' : '') + (sort ? 'Test & Sort' : 'Test All'),
					() => active ? (this.bulk.cancel = true) : start(sort));
				control.disabled = Boolean(this.bulk && !active);
				return control;
			};
			if (this.write && kind !== 'tor' && allKind.length) batch.replaceChildren(
				bulkButton(false), bulkButton(true),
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
				s.enabled === false ? 'Disabled' : 'Enabled', tests[s.id] || ''];
				if (canSelect) {
					const choice = check(selected.has(s.id));
					choice.setAttribute('aria-label', 'Select ' + (s.name || s.id));
					choice.onchange = () => { if (choice.checked) selected.add(s.id); else selected.delete(s.id); redraw(); };
					row.unshift(choice);
				}
				if (this.write) row.push(actions(button('Test', () => this.work(() => runTest(s), false, () => tests[s.id])),
					kind === 'proxy' ? null : button(s.enabled === false ? 'Enable' : 'Disable', () =>
						this.mutate('server_edit', { id: s.id, enabled: s.enabled === false }, 'Server updated.')),
					button(kind === 'proxy' ? 'Edit' : 'Rename', () => {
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
		if (r.reachable === false) return 'Fail · ' + (r.detail || 'Verified HTTPS connection failed.');
		return r.message || r.detail || (r.latency_ms != null ? String(r.latency_ms) + ' ms' : 'Test completed.');
	},
	groupsPage: function() {
		const groups = this.data.groups || [], servers = this.data.servers || [], edit = el('div', {});
		const editor = group => {
			const name = input(group.name || '', { required: true }), enabled = check(group.enabled !== false);
			const ids = [...(group.servers || [])], selected = new Set(), rows = el('div', {}), choices = new Map();
			const source = (kind, title) => section(title, el('div', { class: 'bv-group-source' },
				servers.filter(s => s.kind === kind).map(s => {
					const choice = check(false);
					choices.set(s.id, choice);
					choice.onchange = () => { if (choice.checked) selected.add(s.id); else selected.delete(s.id); };
					return checkLabel(s.name || s.id, choice);
				})));
			const draw = () => {
				rows.replaceChildren(...ids.map((id, i) => {
					const chosen = servers.find(s => s.id === id);
					return actions(el('span', {}, String(i + 1) + '. ' + (chosen ? chosen.name : id)),
						i > 0 && button('Move up', () => { [ids[i - 1], ids[i]] = [ids[i], ids[i - 1]]; draw(); }),
						i < ids.length - 1 && button('Move down', () => { [ids[i], ids[i + 1]] = [ids[i + 1], ids[i]]; draw(); }),
						button('Remove', () => { ids.splice(i, 1); draw(); }));
				}));
				for (const [id, choice] of choices) {
					choice.disabled = ids.includes(id);
					choice.checked = !choice.disabled && selected.has(id);
				}
			};
			const vpnSource = source('vpn', 'VPN Servers'), proxySource = source('proxy', 'Proxy Servers');
			draw();
			return el('div', { class: 'bv-group-columns' }, vpnSource, proxySource,
				section(group.id ? 'Edit Group' : 'Group', form(() => this.mutate('group_save', () => {
					if (!ids.length) throw Error('Select at least one server.');
					return { id: group.id, name: name.value.trim(), enabled: enabled.checked, servers: ids };
				}, 'Group saved.'), 'Save Group', field('Group name', name), checkLabel('Enabled', enabled),
					actions(button('Add selected servers', () => {
						for (const s of servers) if (selected.has(s.id) && !ids.includes(s.id)) ids.push(s.id);
						selected.clear(); draw();
					}), button('Cancel', () => edit.replaceChildren(editor({})))), rows)));
		};
		if (this.write) edit.appendChild(editor({}));
		return section('Group Lists', el('p', { class: 'bv-help' },
			'Save servers in failover order. A working server stays selected. If it fails, the group tries the next server. With Kill Switch enabled, public traffic stays blocked while no server works.'),
			edit, section('Saved server lists', table(['Group', 'Failover order', 'Status', 'Actions'], groups.map(g => [
			g.name, (g.servers || []).map(id => this.labelFor(id)).join(' → '), g.enabled === false ? 'Disabled' : 'Enabled',
			this.write && actions(button('Edit', () => { edit.replaceChildren(editor(g)); edit.scrollIntoView({ block: 'nearest' }); }),
				button('Test', () => this.work(() => this.api('server_test', { id: g.id }), false, r => this.testResult(r))),
				button('Remove', () => this.remove('group', g, 'group_delete')))]), 'No saved groups.')));
	},
	listDestinationSelect: function(current, label, lazy) {
		const saved = current || '';
		const choices = () => [['', 'Leave unassigned'], ['direct', 'Bypass (direct internet)'],
			['blocked', 'Blocked'], ...this.choices(saved, null, false).filter(([id]) => id !== 'direct' && id !== 'blocked')];
		const node = select(lazy ? [[saved, saved === 'direct' ? 'Bypass (direct internet)' : saved ? this.labelFor(saved) : 'Leave unassigned']] : choices(), saved);
		node.setAttribute('aria-label', label);
		if (lazy) {
			// A subscription can contain thousands of exits. Populate the opened selector only.
			const populate = () => {
				node.removeEventListener('focus', populate);
				node.removeEventListener('pointerdown', populate);
				node.replaceChildren();
				appendOptions(node, choices());
				node.value = saved;
			};
			node.addEventListener('focus', populate);
			node.addEventListener('pointerdown', populate);
		}
		return node;
	},
	listsPage: function() {
		const fixed = {
			'030a8fd7-4a18-4a2b-9b82-a4e67c397102': { order: 0, name: 'China Rules', kind: 'china' },
			'b8d4493f-1cf5-486d-92c5-c365ea3c7b13': { order: 1, name: 'Youtube + (TV & Music)', kind: 'youtube' },
			'fc9bf87f-ea37-4864-94ce-68e45752b660': { order: 2, name: 'Apple', kind: 'apple' },
			'e02b2e11-2bb6-4bbc-b30e-3df0f6d5c7c3': { order: 3, name: 'Google', kind: 'google' },
			// Netflix is a normal editable list when saved by the user.
		};
		const lists = [...(this.data.lists || [])].sort((a, b) =>
			(fixed[a.id]?.order ?? 4) - (fixed[b.id]?.order ?? 4));
		const china = this.data.china || {};
		const youtube = this.data.youtube || {};
		const apple = this.data.apple || {};
		const google = this.data.google || {};
		const netflix = this.data.netflix || {};
		const draft = this.listDestinations || (this.listDestinations = new Map());
		const edit = el('div', {});
		const get = async (id, overrides = false) => (await this.api('list_get', { id, overrides })).list;
		const entries = value => value.split(/\r?\n/).filter(line => !line.trim().startsWith('#'))
			.flatMap(line => line.split(',')).map(token => token.trim()).filter(Boolean);
		const exportList = (name, values) => download((name.trim().replace(/[^a-z0-9_.-]+/gi, '-') || 'multi-path') + '.txt',
			values.join('\n') + '\n', 'text/plain');
		const presets = {
			Hulu: ['hulu.com', 'hulustream.com', 'huluim.com'],
			WhatsApp: ['whatsapp.com', 'whatsapp.net', 'wa.me']
		};
		const editor = item => {
			const name = input(item.name || '', { required: true }), enabled = check(item.enabled !== false);
			const exit = this.listDestinationSelect(item.server, 'List destination');
			const includeChina = item.builtin === 'china' ? check(true) : null;
			const preset = select([['', 'Custom list'], ...Object.keys(presets).map(key => [key, key])], '');
			const text = area([...(item.domains || []), ...(item.cidrs || [])].join('\n'), 7);
			text.placeholder = 'example.com\n*.example.net\n203.0.113.42\n198.51.100.0/24';
			text.maxLength = 8 * 1024 * 1024;
			const load = fileToArea(text, '.txt,.csv,.list,.conf,text/plain,text/csv', 8 * 1024 * 1024, err => this.notice(err.message, true));
			const exportButton = button('Download list', () => exportList(name.value, entries(text.value)));
			const updateExport = () => { exportButton.disabled = !text.value.trim(); };
			text.addEventListener('input', updateExport); updateExport();
			preset.onchange = () => {
				if (presets[preset.value]) {
					name.value = preset.value;
					text.value = presets[preset.value].join('\n');
					updateExport();
				}
			};
			const node = form(() => this.mutate('list_save', () => {
				const domains = [], cidrs = [];
				for (const entry of entries(text.value)) {
					if (entry.includes('/') || /^(?:\d+\.){3}\d+$/.test(entry) || entry.includes(':')) cidrs.push(entry);
					else domains.push(entry.startsWith('.') ? '*' + entry : entry);
				}
				if (!domains.length && !cidrs.length && !(includeChina && includeChina.checked)) throw Error('Enter at least one domain, IP address or CIDR.');
				return { id: item.id, name: nonempty(name, 'Enter a list name.'), server: exit.value, enabled: enabled.checked,
					domains, cidrs, builtin: includeChina && includeChina.checked ? 'china' : '' };
			}, 'Multi-Path list saved.'), 'Save list', grid(field('Start from a preset', preset), field('List name', name),
				field('Destination', exit), field('Domains, IP addresses and CIDRs', text, true)),
				el('p', {}, 'Separate entries with commas or new lines. Domains include their subdomains. IP addresses and CIDRs match without DNS.'),
				actions(field('Import or replace from file', load), exportButton, checkLabel('Enabled', enabled),
					includeChina && checkLabel('Include China rules', includeChina)));
			if (item.id) node.lastElementChild.append(button('Cancel edit', () => edit.replaceChildren(editor({}))));
			return section(item.id ? 'Edit Multi-Path list' : 'Add Multi-Path list', node);
		};
		const managedEditor = item => {
			const added = area((item.include || []).join('\n'), 5);
			const excluded = area((item.exclude || []).join('\n'), 5);
			for (const box of [added, excluded]) box.maxLength = 128 * 1024;
			return section('Edit ' + (fixed[item.id]?.name || item.name),
				form(() => this.mutate('list_save', {
					id: item.id, include: entries(added.value), exclude: entries(excluded.value)
				}, 'Built-in list edits saved.'), 'Save edits',
					field('Add domains, IP addresses or CIDRs', added, true),
					field('Exclude exact base entries', excluded, true),
					el('p', {}, 'Updates keep these edits. An exclusion must match a downloaded entry exactly; Download shows the effective list.'),
					button('Cancel edit', () => edit.replaceChildren())));
		};
		if (this.write) edit.append(editor({}));
		const many = lists.length * ((this.data.servers || []).length + (this.data.groups || []).length) > 2000;
		const rows = lists.map(item => {
			const saved = item.server || '', title = fixed[item.id]?.name || item.name;
			const managed = !!fixed[item.id];
			const isYoutube = fixed[item.id]?.kind === 'youtube';
			const isApple = fixed[item.id]?.kind === 'apple';
			const isGoogle = fixed[item.id]?.kind === 'google';
			const isNetflix = fixed[item.id]?.kind === 'netflix';
			const info = isYoutube ? youtube : isApple ? apple : isGoogle ? google : isNetflix ? netflix : china;
			const sum = (Number(item.domain_count) || 0) + (Number(item.cidr_count) || 0);
			const count = sum.toLocaleString() + (sum === 1 ? ' entry' : ' entries');
			const chinaTotal = (Number(info.domains) || 0) + (Number(info.ipv4) || 0) + (Number(info.ipv6) || 0);
			const compact = new Intl.NumberFormat((document.documentElement.lang || 'en').replace('_', '-'),
				{ notation: 'compact', maximumFractionDigits: 1 }).format(chinaTotal);
			const managedSummary = info.available ? compact + ' entries' + (info.error ? ' · Update failed' : '')
				: info.error ? 'Update failed' : 'Update required';
			const heading = el('div', {}, el('strong', {}, title), el('div', { class: 'bv-list-meta' },
				managed ? managedSummary : count));
			if (managed) {
				const stats = [['domains', 'domains'], ['ipv4', 'IPv4 ranges'], ['ipv6', 'IPv6 ranges']]
					.filter(([key]) => typeof info[key] === 'number').map(([key, label]) => info[key].toLocaleString() + ' ' + label);
				const lines = [];
				if (info.error) lines.push(info.available ? 'Last update failed; previous rules kept: ' + info.error
					: 'Last update failed: ' + info.error);
				if (info.available) {
					lines.push('Entries: ' + stats.join(' · ') + '.');
					if (item.include_count || item.exclude_count) lines.push('Saved edits: ' +
						(item.include_count || 0) + ' added, ' + (item.exclude_count || 0) +
						' excluded. Download shows the effective list.');
					lines.push(isApple ? 'Apple domains and address ranges. China-specific .cn Apple domains remain in China Rules. Update pulls the verified repository base.'
						: isGoogle ? 'Google destinations, separate from YouTube. Update pulls the verified repository base.'
						: isYoutube ? 'Includes the existing YouTube domains and user supplied IPv4 and IPv6 ranges. IPs may be shared or stale.'
						: isNetflix ? 'Includes Netflix domains and user supplied IPv4 and IPv6 ranges. IPs may be shared or stale.'
						: 'Includes domain and subdomain rules, IPv4 and IPv6 network ranges, GeoSite CN hostname data, and GeoIP CN ranges.');
					if (typeof info.regexSuffixDomains === 'number') lines.push(info.regexSuffixDomains.toLocaleString() + ' regex rules were converted to suffix rules.');
					if (typeof info.unsupportedGeoRules === 'number') lines.push(info.unsupportedGeoRules.toLocaleString() + ' exact-name, keyword or regex hostname patterns require host matching.');
					if (Array.isArray(info.sources) && info.sources.length) {
						lines.push('Sources: ' + info.sources.map(source => {
							try { return new URL(source.url).hostname + ' · ' + Number(source.entries || 0).toLocaleString() + ' entries'; }
							catch (_) { return Number(source.entries || 0).toLocaleString() + ' entries'; }
						}).join('; ') + '.');
					}
					if (info.updated) lines.push('Last repository update: ' + new Date(info.updated * 1000).toLocaleString() + '.');
					if (info.nextUpdateAt) lines.push('Next scheduled pull: ' + new Date(info.nextUpdateAt * 1000).toLocaleString() + ' UTC (GitHub Actions may start later).');
				} else lines.push('Get the validated repository snapshot before assigning this list. The list starts unassigned.');
				heading.append(detail('Details', el('p', {}, lines.join(' '))));
			}
			let destination = this.labelFor(saved);
			const controls = [];
			if (this.write) {
				const select = this.listDestinationSelect(draft.has(item.id) ? draft.get(item.id) : saved, 'Destination for ' + title, many);
				const save = el('button', { type: 'submit', class: 'btn cbi-button', 'aria-label': 'Save destination for ' + title }, 'Save');
				const changed = () => {
					save.disabled = select.value === saved;
					if (save.disabled) draft.delete(item.id); else draft.set(item.id, select.value);
				};
				select.addEventListener('change', changed); changed();
				destination = el('form', { class: 'bv-list-destination' }, select, save);
				destination.addEventListener('submit', event => {
					event.preventDefault();
					if (select.value !== saved) {
						if (managed && select.value && !info.available) { this.notice('Get the managed rules before assigning a destination.', true); return; }
						this.mutate('list_destination', { id: item.id, server: select.value },
							'Destination saved. Open a new connection to use the updated route.');
					}
				});
				const ping = button('Test', () => this.work(async () => {
					const result = this.testResult(await this.api('server_test', { id: saved }));
					this.tests[saved] = result;
					pingResult.textContent = result;
				}, false, 'Destination test complete.'));
				ping.disabled = !saved || saved === 'direct' || saved === 'blocked';
				ping.setAttribute('aria-label', 'Test destination for ' + title);
				controls.push(ping);
				if (managed) {
					controls.push(button(info.available ? 'Update' : 'Get Rules', () => isApple || isGoogle
						? this.staticRulesUpdate(isApple ? 'apple' : 'google')
						: isYoutube ? this.youtubeUpdate() : isNetflix ? this.netflixUpdate() : this.chinaUpdate()));
					controls.push(button('Edit', () => this.work(async () => {
						edit.replaceChildren(managedEditor(await get(item.id, true)));
						edit.scrollIntoView({ block: 'nearest' });
					}, false, 'List edits loaded.')));
					controls.push(button('Download', () => this.work(async () => {
						const full = await get(item.id);
						exportList(title, [...(full.domains || []), ...(full.cidrs || [])]);
					}, false, 'List downloaded.')));
				} else {
					controls.push(button('Edit', () => this.work(async () => {
						edit.replaceChildren(editor(await get(item.id))); edit.scrollIntoView({ block: 'nearest' });
						edit.querySelector('input[type=text]').focus();
					}, false, 'List loaded.')));
					const exportButton = button('Download', () => this.work(async () => {
						exportButton.textContent = 'Preparing…';
						try {
							const full = await get(item.id);
							exportList(title, [...(full.domains || []), ...(full.cidrs || [])]);
						} finally { exportButton.textContent = 'Download'; }
					}, false, 'List downloaded.'));
					controls.push(exportButton, button('Remove', () => this.remove('list', item, 'list_delete')));
				}
			}
			const pingResult = el('span', { role: 'status' }, this.tests[saved] || '');
			const status = item.enabled === false ? 'Disabled' : !saved ? 'Unassigned' : this.data.enabled ? 'Assigned' : 'Assigned · routing off';
			return [heading, destination, status, pingResult, this.write && actions(...controls)];
		});
		return section('Multi-Path Settings', edit, el('h3', {}, 'Saved Multi-Path lists'),
			table(['List', 'Destination', 'Routing', 'Test result', 'Actions'], rows, 'No saved lists.'));
	},
	ruleFields: function(rule, allowBareKill = true, allowTorrent = false, allowInherit = false) {
		const choices = allowInherit ? [['inherit', 'Use Default Connection'], ...modes] : modes;
		const mode = select(choices, rule.mode || (allowInherit ? 'inherit' : 'off'));
		const target = select(this.choices(rule.server, 'Choose a server'), rule.server || '');
		const kill = check(rule.kill_switch !== false), filter = check(Array.isArray(rule.list_ids));
		const torrent = allowTorrent ? check(rule.torrent_mode === true) : null;
		const lists = (this.data.lists || []).map(list => [list, check((rule.list_ids || []).includes(list.id))]);
		const serverField = field('Default server', target);
		const killField = checkLabel('Kill Switch', kill), filterField = checkLabel('Choose specific Multi-Path lists', filter);
		const torrentField = torrent && checkLabel('Torrent Mode', torrent);
		const torrentNote = torrent && el('p', { class: 'bv-help' },
			'IPv4 only. Public IPv6 is blocked; IPv6 torrent support is planned for a future update.');
		const listField = el('div', { class: 'bv-checks' }, lists.map(([list, node]) => checkLabel(list.name, node)));
		const update = () => {
			const useExit = ['full', 'combined'].includes(mode.value), useLists = ['multipath', 'combined'].includes(mode.value);
			serverField.hidden = !useExit;
			killField.hidden = !useExit && !(useLists && allowBareKill);
			if (torrent) {
				torrent.disabled = mode.value !== 'full';
				if (torrent.disabled) torrent.checked = false;
				kill.disabled = torrent.checked;
				if (torrent.checked) kill.checked = true;
			}
			filterField.hidden = !useLists; listField.hidden = !useLists || !filter.checked;
		};
		mode.onchange = filter.onchange = update;
		if (torrent) torrent.onchange = update;
		update();
		return {
			nodes: el('div', {}, grid(field('Routing mode', mode), serverField), actions(killField, torrentField, filterField), torrentNote, listField),
			read: () => {
				const out = {
					mode: mode.value, server: ['full', 'combined'].includes(mode.value) ? nonempty(target, 'Choose a default server.') : '',
					kill_switch: (['full', 'combined'].includes(mode.value) ||
						allowBareKill && mode.value === 'multipath') && (kill.checked || torrent?.checked), list_ids: null
				};
				if (torrent) out.torrent_mode = mode.value === 'full' && torrent.checked;
				if (['multipath', 'combined'].includes(mode.value) && filter.checked) out.list_ids = lists.filter(([, n]) => n.checked).map(([l]) => l.id);
				return out;
			}
		};
	},
	networkPanel: function(tail) {
		const policy = (tail ? this.data.tailscale_network : this.data.network) || {};
		const enabled = Boolean(policy.enabled);
		const coverage = select([['devices', 'Only Devices I choose'], ['whole', 'Whole-Network coverage']], policy.coverage || 'devices');
		const rules = this.ruleFields(policy);
		const interfaces = (this.data.interfaces || []).filter(i => !['wan', 'wan6', 'lo', 'loopback', 'tailscale0'].includes(i.name)).map(i => [i, check((policy.interfaces || ['lan']).includes(i.name))]);
		const ifacePanel = el('div', { class: 'bv-checks' }, interfaces.map(([i, node]) =>
			checkLabel(i.name + (i.device && i.device !== i.name ? ' (' + i.device + ')' : ''), node)));
		const save = enable => this.mutate('network_save', () => {
			if (enable === false) return { enabled: false, scope: tail ? 'tailscale' : 'local' };
			const cfg = { coverage: coverage.value, interfaces: tail ? ['tailscale0'] : interfaces.filter(([, c]) => c.checked).map(([i]) => i.name) };
			if (!cfg.interfaces.length) throw Error('Select at least one managed interface.');
			if (tail) cfg.scope = 'tailscale';
			if (enable !== undefined) cfg.enabled = enable;
			return Object.assign(cfg, coverage.value === 'whole' ? rules.read() :
				{ mode: 'off', server: '', kill_switch: policy.kill_switch !== false });
		}, enable === false ? 'Routing disabled.' : enable === true ? 'Routing enabled.' : 'Network settings saved.');
		if (!this.write) return section(tail ? 'Tailscale routing' : 'Local routing', el('p', {},
			(enabled ? 'Enabled' : 'Off') + ' · ' + (policy.coverage === 'whole' ? 'Every device on selected LANs' : 'Selected devices only')));
		const help = el('p', { class: 'bv-help' });
		const explain = () => {
			help.textContent = coverage.value === 'whole'
				? 'All devices on the selected LANs use the rule below. Add a device rule to override it.'
				: tail ? 'Only devices with a saved rule below use Blank VPN routing. Other devices keep their normal connection.'
					: 'Devices without an individual rule follow Default Connection.';
			rules.nodes.hidden = coverage.value !== 'whole';
		};
		coverage.onchange = explain; explain();
		return section(tail ? 'Tailscale routing' : 'Local routing', field('Who should use these routing rules?', coverage), help,
			!tail && el('fieldset', { class: 'bv-interface-group' }, el('legend', {}, 'Interface'), ifacePanel), rules.nodes,
			actions(button('Save', () => save(undefined)), button(enabled ? 'Disable VPN' : 'Save and Enable VPN', () => save(!enabled), !enabled)));
	},
	devicePanel: function(tail) {
		const rules = (this.data.devices || []).filter(d => (d.interface === 'tailscale0') === tail);
		const scope = (tail ? this.data.tailscale_network : this.data.network) || {};
		const discovered = tail ? ((this.data.tailscale || {}).peers || []).map(p => ({
			interface: 'tailscale0', name: p.name, ip: p.ip || (p.ips || []).find(x => !x.includes(':')) || (p.ips || [])[0]
		})) :
			(this.data.discovered || []).filter(d => d.interface !== 'tailscale0');
		const edit = el('div', {});
		const helpTitle = el('h3', { id: 'bv-device-mode-help-title' });
		const helpText = el('p', {});
		const helpDialog = el('dialog', { class: 'bv-mode-dialog', 'aria-labelledby': 'bv-device-mode-help-title' },
			helpTitle, helpText, button('Close', () => helpDialog.close()));
		const helpHeading = (title, description) => el('button', { type: 'button', class: 'bv-mode-help-link',
			onclick: () => { helpTitle.textContent = localLabel(title); helpText.textContent = localLabel(description); helpDialog.showModal(); }
		}, title);
		const open = rule => {
			const names = tail ? [['tailscale0', 'tailscale0']] :
				(this.data.interfaces || []).map(i => [i.name, i.name + (i.device && i.device !== i.name ? ' (' + i.device + ')' : '')]);
			if (rule.interface && !names.some(p => p[0] === rule.interface)) names.push([rule.interface, rule.interface]);
			const iface = select(names, rule.interface || 'lan'), ip = input(rule.ip || '', { required: true }),
				mac = input(rule.mac || ''), name = input(rule.name || ''), enabled = check(rule.enabled !== false);
			const ipv6 = input(rule.ipv6 || '');
			const bypass = check(rule.bypass);
			const allowBypass = scope.coverage === 'whole' && !scope.kill_switch && scope.mode !== 'blocked';
			const rf = this.ruleFields(rule, true, scope.coverage === 'devices', true);
			const editor = form(() => this.mutate('device_save', () => Object.assign({
				id: rule.id, interface: iface.value,
				ip: nonempty(ip, 'Enter an IP address.'), ipv6: ipv6.value.trim(), mac: tail ? '' : mac.value.trim(),
				name: name.value.trim() || ip.value.trim(), enabled: enabled.checked, bypass: allowBypass && bypass.checked,
				torrent_mode: scope.coverage === 'devices' && rule.torrent_mode === true
			}, rf.read()),
				'Device rule saved.'), 'Save rule', grid(field('Device name', name), field('IP address', ip), field('IPv6 address (optional)', ipv6), field('Interface', iface),
					!tail && field('MAC address (optional)', mac)), actions(checkLabel('Enabled', enabled), allowBypass && checkLabel('Bypass Whole-Network coverage for this device', bypass)), rf.nodes);
			edit.replaceChildren(section(rule.id ? 'Edit device rule' : 'Add device rule', editor,
				button('Cancel', () => edit.replaceChildren())));
			edit.scrollIntoView({ block: 'nearest' });
		};
		const mname = id => { const m = modes.find(p => p[0] === id); return id === 'inherit' ? 'Use Default Connection' : m ? m[1] : id; };
		const matches = (rule, device) => rule.interface === device.interface &&
			(device.mac && rule.mac ? device.mac.toLowerCase() === rule.mac.toLowerCase() : device.ip && device.ip === rule.ip);
		const seen = new Set();
		const row = (device, rule, online) => {
			if (rule) seen.add(rule.id);
			const fallback = this.data.default_connection || { mode: 'off' };
			const explicit = rule && rule.enabled !== false && rule.mode !== 'inherit';
			const defaultApplies = !tail && scope.enabled && scope.coverage === 'devices' &&
				fallback.mode !== 'off' && !explicit;
			const torrent = check(rule?.torrent_mode === true);
			torrent.disabled = !this.write || !rule || rule.mode !== 'full' || scope.coverage !== 'devices';
			if (!torrent.disabled) torrent.onchange = () => this.mutate('device_save', () =>
				({ ...rule, torrent_mode: torrent.checked, kill_switch: torrent.checked || rule.kill_switch === true }),
				'Device rule saved.');
			const kill = check(defaultApplies ? fallback.kill_switch === true : rule?.kill_switch === true);
			kill.disabled = !this.write || !rule || !['full', 'combined', 'multipath'].includes(rule.mode) ||
				scope.coverage !== 'devices' || rule.torrent_mode === true;
			if (!kill.disabled) kill.onchange = () => this.mutate('device_save', () =>
				({ ...rule, kill_switch: kill.checked }), 'Device rule saved.');
			return [device.name || rule?.name || '—',
				[device.ip || rule?.ip, device.mac || rule?.mac, device.interface || rule?.interface].filter(Boolean).join(' · ') || '—',
				online ? 'Online' : 'Offline',
				defaultApplies && fallback.server ? this.labelFor(fallback.server)
					: defaultApplies && fallback.mode === 'multipath' ? 'Multi-Path'
						: rule?.server ? this.labelFor(rule.server) : '—',
				defaultApplies ? mname(fallback.mode) + ' · Default Connection' : rule ? mname(rule.mode) : 'No rule',
				torrent,
				kill,
				this.write && actions(rule ? button('Edit', () => open(rule)) : button('Assign', () => open(device)),
					rule && button('Remove', () => this.remove('device rule', rule, 'device_delete')))];
		};
		const rows = discovered.map(device => row(device, rules.find(rule => matches(rule, device)), true));
		for (const rule of rules) if (!seen.has(rule.id)) rows.push(row(rule, rule, false));
		return section('Devices and routing rules', helpDialog, el('p', { class: 'bv-help' },
			'Choose a device and set its server. Edit opens its routing options.'),
			actions(button('Refresh', () => this.refresh()), this.write && button('Add device rule', () => open({}))), edit,
			table(['Device', 'Address', 'Availability', 'Server', 'Routing',
				helpHeading('Torrent Mode', 'For All traffic routes only. Torrent Mode currently supports IPv4 only; public IPv6 is blocked. IPv6 torrent support is planned for a future update. IPv4 public traffic and DNS use the selected tunnel. Bypass and Multi-Path lists are ignored, Kill Switch stays on, and public internet stops if the tunnel fails. Local network access remains.'),
				helpHeading('Kill Switch', 'If the selected VPN or proxy fails, public traffic cannot fall back to the local ISP. Explicit Bypass destinations may still use the ISP unless Torrent Mode is enabled. Local network access remains.'),
				'Settings'], rows,
				'No devices or saved rules.', 'bv-device-table'));
	},
	defaultConnectionPanel: function() {
		const policy = this.data.default_connection || { mode: 'off', server: '', kill_switch: false };
		const fields = this.ruleFields(policy, false);
		const available = (this.data.network || {}).coverage !== 'whole';
		const save = button('Save', () => this.mutate('default_connection_save', () => fields.read(),
			'Default Connection saved. Existing device rules keep their own settings.'));
		save.disabled = !available;
		return section('Default Connection', el('p', { class: 'bv-help' },
			'New and other unassigned Local devices use this connection. Saved device rules take priority.'),
			!available && el('p', { class: 'bv-help' }, 'Select Only Devices I choose in Local routing to use a default connection.'),
			this.write && fields.nodes, this.write && actions(save));
	},
	networkPage: function() {
		const errors = (this.data.runtime || {}).errors || [];
		return el('div', {}, errors.length > 0 && section('Routing needs attention',
			el('ul', {}, errors.map(e => el('li', {}, typeof e === 'string' ? e : e.message || JSON.stringify(e))))),
			this.networkPanel(false), this.defaultConnectionPanel(), this.devicePanel(false));
	},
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
		function pass(exporting) {
			if (!isPrivate) return {};
			if (password.value.length < (exporting ? 16 : 12))
				throw Error(exporting ? 'Enter a backup password of at least 16 characters.' :
					'Enter the password used to create this backup (at least 12 characters).');
			return { password: password.value };
		}
		const file = el('input', { type: 'file', accept: '.json,application/json' });
		const preview = el('div', {}), restore = button(isPrivate ? 'Restore private data' : 'Restore settings', () => {
			if (!window.confirm('Restore these settings on this router?')) return;
			this.mutate(kind + '_restore', () => Object.assign(pass(), { backup: pending, confirmation: token }), 'Settings restored.');
		}, true);
		let pending = null, token = '';
		const clear = () => { pending = null; token = ''; preview.replaceChildren(); restore.hidden = true; };
		clear(); file.onchange = password.oninput = clear;
		return section(isPrivate ? 'Saved logins and proxy servers' : 'Routing settings',
			el('p', { class: 'bv-help' }, isPrivate ?
				'Download this encrypted file to preserve saved sign-ins, proxy subscriptions and server names. Keep the file and password private.' :
				'This file preserves device names, routing rules and Multi-Path lists. Restore on this router using its existing tunnels.'),
			isPrivate && field('Backup password (16 characters or more for new backups)', password),
			actions(button(isPrivate ? 'Download encrypted private data' : 'Download settings backup', () => this.work(async () => {
				const r = await this.api(kind + '_export', pass(true));
				download('blankvpn-' + (isPrivate ? 'private' : 'policy') + '.json', JSON.stringify(r.backup, null, 2));
				password.value = ''; clear();
			}, false, 'Backup downloaded.'))), field('Restore a backup file', file),
			actions(button(isPrivate ? 'Preview private restore' : 'Preview restore', () => this.work(async () => {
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
			const nodes = [el('p', {}, 'Application and bundled Mihomo, Xray, sing-box and tun2socks: BlankNetworks/BlankiStoreOS release.'),
				el('p', {}, state.message || available.message || 'Installed version ' + this.data.version)];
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
			nodes.push(el('p', {}, 'Saved proxy subscriptions refresh once after boot. Optional six-hour refresh remains available in Proxy Login. VPN server catalogs refresh from each provider in VPN Login.'));
			body.replaceChildren(...nodes);
			watch();
		};
		draw();
		return panel;
	},
	systemPage: function() {
		const appearance = select([['system', 'System theme'], ['day', 'Day'], ['night', 'Night'],
			['lookout', 'Lookout visual preview (sample data)']], this.appearance);
		appearance.onchange = () => {
			this.appearance = appearance.value;
			this.base.setAttribute('data-appearance', appearance.value === 'lookout' ? 'system' : appearance.value);
			try { window.localStorage.setItem('blankvpn-appearance', appearance.value); } catch (_) { /* Browser storage may be disabled. */ }
			this.redraw();
		};
		const previewUrl = L.resource('blankvpn/lookout-preview.html');
		const preview = this.appearance === 'lookout' && el('div', { class: 'bv-lookout-preview' },
			el('p', {}, 'This visual preview uses sample data. Its controls cannot change routing, DNS, or this router. Choose another Appearance option to return to Blank VPN.'),
			el('p', {}, el('a', { href: previewUrl, target: '_blank', rel: 'noopener noreferrer' }, 'Open the preview in a full window')),
			el('iframe', { src: previewUrl, title: 'Blank VPN Lookout-inspired visual preview',
				sandbox: 'allow-scripts', loading: 'lazy' }));
		return el('div', {}, section('System Settings', field('Appearance', appearance), preview,
			el('p', { class: 'bv-help' }, 'Package version ' + (this.data.version || 'unknown'))),
			this.appearance !== 'lookout' && this.updatePanel(),
			this.appearance !== 'lookout' && this.write && section('Back up and restore', el('p', {}, 'Restore on the router that created the backup. Disable routing before restoring.'),
				this.backupPanel(false), this.backupPanel(true)));
	}
});
