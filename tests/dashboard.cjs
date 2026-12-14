// Run in a browser with `node tests/dashboard.cjs /path/to/chrome`.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { pathToFileURL } = require('node:url');

async function runChecks(source, localeSource) {
	const assert = (value, text) => { if (!value) throw Error(text); };
	const localeClass = new Function('baseclass', localeSource)({ extend: methods => {
		function Locale() { Object.assign(this, methods); }
		return Locale;
	} });
	assert(typeof localeClass === 'function', 'LuCI locale module did not return a class constructor');
	const locale = new localeClass();
	let writable = true;
	const calls = [];
	let dropDestinationResponse = false;
	let listOverlapFails = false;
	let chinaRouterDnsFails = true;
	let proxyApiError = false, proxyProbeFails = false;
	let bulkErrorId = '', activeServerTests = 0, peakServerTests = 0;
	let urKeySaved = false;
	const servers = Array.from({ length: 1031 }, (_, i) => ({
		id: 'p' + i, name: i ? 'Server ' + i : '<img src=x onerror=alert(1)>',
		kind: 'proxy', type: 'socks5', enabled: true
	}));
	servers[500] = { id: 'ur-proxy', name: 'URnetwork · China', kind: 'proxy', provider: 'other',
		protocol: 'https', host: 'edge.bringyour.com', enabled: true };
	const state = {
		ok: true, version: 'fixture', enabled: false, servers, subscriptions: [], groups: [],
		subscription_tunnel: { enabled: false, id: '' },
		network: { coverage: 'devices', interfaces: ['lan'], enabled: false },
		tailscale_network: { coverage: 'devices', interfaces: ['tailscale0'], enabled: false },
		interfaces: [{ name: 'lan', device: 'br-lan' }, { name: 'wan', device: 'eth1' }],
		tor_update: { stage: 'idle', message: 'Tor packages are checked on request.' },
		discovered: [{ name: 'Phone', ip: '192.168.1.9', mac: '02:00:00:00:00:01', interface: 'lan' }],
		devices: [], lists: [], tailscale: { installed: true, running: true, peers: [], ips: [] },
		relay: { enabled: false }, runtime: { enabled: false, exits: {}, errors: [] }
	};
	state.china = { available: false };
	const china = { id: '030a8fd7-4a18-4a2b-9b82-a4e67c397102', name: 'China Rules', builtin: 'china', managed: true, server: '', enabled: true };
	const youtube = { id: 'b8d4493f-1cf5-486d-92c5-c365ea3c7b13', name: 'Youtube + (TV & Music)', builtin: 'youtube', managed: true, server: '', enabled: true };
	const apple = { id: 'fc9bf87f-ea37-4864-94ce-68e45752b660', name: 'Apple', builtin: 'apple', managed: true, server: '', enabled: true };
	const google = { id: 'e02b2e11-2bb6-4bbc-b30e-3df0f6d5c7c3', name: 'Google', builtin: 'google', managed: true, server: '', enabled: true };
	const netflix = { id: 'c86dbf82-a3ed-431d-a166-7c61f5dfa451', name: 'Netflix', managed: false,
		server: '', enabled: true, domain_count: 243, cidr_count: 40 };
	youtube.name = 'China Rules';
	state.youtube = { available: true, domains: 8, ipv4: 17205, ipv6: 17052 };
	state.apple = { available: true, domains: 23, ipv4: 1, ipv6: 3 };
	state.google = { available: true, domains: 1209, ipv4: 0, ipv6: 0 };
	state.netflix = { available: true, domains: 243, ipv4: 25, ipv6: 15 };
	const custom = { id: 'television', name: 'British TV', server: '', enabled: true, domain_count: 2, cidr_count: 0 };
	state.lists.push(custom, netflix, china, youtube, apple, google);
	const listEntries = new Map([[custom.id, { domains: ['channel4.com', 'bbc.co.uk'], cidrs: [] }],
		[youtube.id, { domains: ['youtube.com'], cidrs: ['142.250.0.0/16'] }],
		[netflix.id, { domains: ['netflix.com'], cidrs: ['198.51.100.0/24'] }]]);
	const transport = {
		status: async () => state,
		action: async (name, args) => {
			calls.push({ name, args });
			if (name === 'router_address') return { ok: true, address: '198.51.100.42', scope: 'public' };
			if (name === 'tor_update_check') {
				state.tor_update = { stage: 'checked', message: 'Native Tor update available.', available: true,
					installed: { tor: '0.4.9.13-r1', 'tor-geoip': '0.4.9.13-r1' }, packages: ['tor'] };
				return state.tor_update;
			}
			if (name === 'china_update' && chinaRouterDnsFails) {
				chinaRouterDnsFails = false;
				throw Error('Router DNS cannot resolve raw.githubusercontent.com.');
			}
			if (name === 'china_update' || name === 'china_import') { state.china = { available: true, domains: 45000, ipv4: 1200, ipv6: 300,
				unsupportedGeoRules: 12, updated: 1796065093, nextUpdateAt: 1796623200,
				sources: [{ url: 'https://example.com/china', entries: 45000 }] }; return { ok: true, ...state.china }; }
			if (name === 'proxy_tor') {
				const saved = state.servers.find(s => s.kind === 'tor');
				if (saved) saved.enabled = args.enabled;
				else state.servers.push({ id: 'tor', kind: 'tor', core: 'tor', name: args.name, enabled: args.enabled });
				return { ok: true, id: 'tor' };
			}
			if (name === 'proxy_tor_status') return { ok: true, bootstrap: 20, ready: false,
				local_host: '127.0.0.1', local_port: 9050, lan_host: '192.168.1.1', lan_port: 9050,
				tailnet: { installed: true, host: '100.101.102.103', port: 19050, message: 'Enabled · tailnet only' } };
			if (name === 'list_destination') {
				if (listOverlapFails) {
					listOverlapFails = false;
					return { ok: false, error: 'A Multi-Path entry overlaps another routed list. Open Details to see the conflict.',
						overlap: [{ kind: 'domain', list: 'British TV', entry: '.uk', otherList: 'Netflix', otherEntry: 'netflix.co.uk' }] };
				}
				const list = state.lists.find(l => l.id === args.id); list.server = args.server;
				if (dropDestinationResponse) {
					dropDestinationResponse = false;
					throw Error('Connection interrupted');
				}
				return { ok: true, id: list.id, list: { ...list } };
			}
			if (name === 'list_get') return { ok: true, list: args.overrides
				? { ...state.lists.find(l => l.id === args.id), include: state.lists.find(l => l.id === args.id).include || [],
					exclude: state.lists.find(l => l.id === args.id).exclude || [] }
				: { ...state.lists.find(l => l.id === args.id), ...listEntries.get(args.id) } };
			if (name === 'list_save') {
				if (args.include && args.exclude) {
					const saved = state.lists.find(l => l.id === args.id);
					saved.include = args.include; saved.exclude = args.exclude;
					return { ok: true, id: saved.id, list: { ...saved } };
				}
				const list = { id: args.id || 'fixture-list', name: args.name, server: args.server, enabled: true, domain_count: args.domains.length, cidr_count: args.cidrs.length };
				listEntries.set(list.id, { domains: args.domains, cidrs: args.cidrs });
				state.lists = [...state.lists.filter(l => l.id !== list.id), list];
				return { ok: true, id: list.id, list };
			}
			if (name === 'network_save') { state.enabled = args.enabled; state.network.enabled = args.enabled; state.runtime.enabled = args.enabled; }
			if (name === 'default_connection_save') state.default_connection = { ...args };
			if (name === 'provider_status') return { ok: true, authenticated: args.provider === 'mullvad' };
			if (name === 'urnetwork_status') return { ok: true, authenticated: urKeySaved };
			if (name === 'urnetwork_host_status') return { ok: true, supported: true, installed: false, enabled: false, signed_in: false };
			if (name === 'urnetwork_login') { urKeySaved = true; return { ok: true, authenticated: true }; }
			if (name === 'urnetwork_locations') return { ok: true, locations: [{ id: 'location-1', name: 'Canada', type: 'country', providers: 12 }] };
			if (name === 'urnetwork_proxies') return { ok: true, pro: true, proFeaturesEnforced: true,
				proxies: [{ id: 'proxy-1', name: 'Canada', wireguard: true, socks5: true }] };
			if (name === 'provider_login') {
				if (args.provider === 'ivpn' && !args.confirmation) return { ok: true, authenticated: false, challenge: 'totp' };
				if (args.provider === 'mysterium') return { ok: true, pending: true, url: 'https://app.mysteriumvpn.com/oauth/authorize?id=fixture' };
				return { ok: true, authenticated: true };
			}
			if (name === 'provider_servers') return { ok: true, servers: [{ id: 'm1', name: 'Montréal', country: 'Canada', city: 'Montréal' }] };
			if (name === 'server_test') {
				activeServerTests++;
				peakServerTests = Math.max(peakServerTests, activeServerTests);
				try {
					if (bulkErrorId) await new Promise(resolve => setTimeout(resolve, 8));
					if (proxyApiError || args.id === bulkErrorId) throw Error('Router test unavailable');
					if (proxyProbeFails) return { ok: true, reachable: false, detail: 'Verified HTTPS request failed' };
				} finally { activeServerTests--; }
			}
			if (name === 'server_delete_many') return { ok: true };
			if (name === 'proxy_subscription_tunnel') {
				state.subscription_tunnel = { ...args };
				return { ok: true };
			}
			return { ok: true, latency_ms: 42 };
		}
	};
	const factory = new Function('view', 'transport', 'L', 'locale', source);
	const page = factory({ extend: o => o }, transport, { hasViewPermission: () => writable, resource: p => p }, locale);
	const root = page.render(await page.load());
	document.body.appendChild(root);
	assert(page.choices(null, null, false).some(([id, name, group]) =>
		id === 'ur-proxy' && name === 'China (Proxy)' && group === 'URnetwork'),
		'URnetwork HTTPS proxy must have its own labeled routing group');
	assert(root.querySelector('.bv-head')?.tagName === 'DIV' &&
		root.querySelector('.bv-head h2')?.textContent.startsWith('Blank VPN & Proxy'),
		'The title must avoid Argon theme header styling and its full-width blue bar');
	assert(document.head.querySelector('#blankvpn-dashboard-style')?.href.includes('dashboard.css?v=') &&
		!root.querySelector('link[rel="stylesheet"]') &&
		window.getComputedStyle(root).backgroundColor === 'rgb(245, 247, 251)' &&
		window.getComputedStyle(root.querySelector('section')).borderTopStyle === 'solid',
		'The OPNsense-style dashboard shell and panels must load under LuCI');
	assert(root.querySelector('.bv-tabs button:last-child')?.textContent === 'System Settings',
		'In-dashboard package update path is not visible');
	const buttons = () => Array.from(root.querySelectorAll('button'));
	const button = text => {
		const match = buttons().find(n => n.textContent === text);
		assert(match, 'Missing button: ' + text);
		return match;
	};
	const click = name => button(name).click();
	const tick = () => new Promise(r => setTimeout(r, 0));
	const labeled = name => Array.from(root.querySelectorAll('label')).find(n => n.firstChild?.textContent === name)?.querySelector('input,select,textarea');
	const choose = async key => {
		const picker = labeled('VPN service'); picker.value = key; picker.onchange(); await tick();
	};
	const services = ['AirVPN', 'AzireVPN', 'ExpressVPN', 'hide.me', 'IVPN', 'Mullvad', 'Mysterium VPN', 'NordVPN', 'OpenVPN', 'Other VPN', 'OVPN', 'Private Internet Access', 'Proton VPN', 'URnetwork', 'VyprVPN', 'Windscribe'];
	const picker = labeled('VPN service');
	assert(picker.value === 'mullvad' && Array.from(picker.options, o => o.textContent).join('|') === services.join('|'), 'VPN services or order differ from OPNsense');
	assert(root.querySelector('section h3')?.textContent.startsWith('VPN Service') &&
		root.querySelector('section h3 .bv-route-link')?.textContent === '(Choose routing)' &&
		!Array.from(root.querySelectorAll('section h3')).some(h => h.textContent === 'Mullvad'),
		'Selected VPN service was repeated as a panel title');
	click('(Choose routing)');
	assert(root.querySelector('button[aria-current="page"]')?.textContent === 'Local Network',
		'VPN Choose routing must open Local Network');
	click('VPN Login');
	await choose('urnetwork');
	await tick();
	assert(labeled('URnetwork API key')?.type === 'password' && button('Install verified provider'),
		'URnetwork VPN Login must show account and host setup');
	assert(root.textContent.includes('VPN Servers or Proxies') && root.textContent.includes('Host'),
		'URnetwork VPN, proxy and host guidance must be visible before sign-in');
	labeled('URnetwork API key').value = 'urn_fixture-key'; click('Save API key'); await tick();
	assert(calls.some(c => c.name === 'urnetwork_login' && c.args.key === 'urn_fixture-key'),
		'URnetwork API key was not sent to the router');
	labeled('Enter country or city').value = 'Canada'; click('Find locations'); await tick();
	assert(calls.some(c => c.name === 'urnetwork_locations' && c.args.query === 'Canada') &&
		Array.from(labeled('Location').options).some(o => o.value === 'location-1') &&
		labeled('Location').value === 'location-1' &&
		labeled('New connection name').value === 'Canada', 'URnetwork search must select the matching location and name');
	labeled('New connection name').value = 'My Canada proxy'; labeled('New connection name').oninput();
	labeled('Location').value = 'best'; labeled('Location').onchange();
	click('Add to VPN Servers'); await tick();
	assert(calls.some(c => c.name === 'urnetwork_tunnel' && c.args.location === 'best' && c.args.mode === 'auto' &&
		c.args.name === 'My Canada proxy'),
		'URnetwork Best Available VPN was not created');
	assert(Array.from(labeled('Connection mode').options, o => o.textContent).join('|') === 'Auto|Web|Streaming',
		'URnetwork connection modes differ from the app');
	labeled('Location').value = 'location-1';
	labeled('Connection mode').value = 'quality'; click('Add to Proxies'); click('Save proxy'); await tick();
	assert(calls.some(c => c.name === 'urnetwork_create' && c.args.location === 'location-1' && c.args.mode === 'quality'),
		'URnetwork Web mode was not sent to the router');
	labeled('Connection mode').value = 'speed'; click('Add to Proxies'); click('Save proxy'); await tick();
	assert(calls.some(c => c.name === 'urnetwork_create' && c.args.mode === 'speed'),
		'URnetwork Streaming mode was not sent to the router');
	page.ur = Object.assign(page.ur, { pro: false, proFeaturesEnforced: false,
		proxies: [{ id: 'proxy-1', name: 'Canada', wireguard: false, socks5: false }],
		connectionsLoaded: true, selectedConnection: 'proxy-1' });
	page.redraw();
	assert(labeled('Use connection').value === 'proxy-1' && labeled('Location').disabled,
		'An existing free-plan connection should be selected by default');
	labeled('Enter country or city').value = 'Canada'; click('Find locations'); await tick();
	assert(labeled('Use connection').value === 'new' && labeled('Location').value === 'location-1' &&
		!labeled('Location').disabled && button('Add to VPN Servers').disabled &&
		root.textContent.includes('free account already has one hosted connection'),
		'City search must remain selectable and explain the hosted connection limit');
	page.ur = Object.assign(page.ur, { proxies: [], hostedCount: 0, selectedConnection: 'new' });
	page.redraw();
	assert(button('Add to VPN Servers').disabled && !button('Add to Proxies').disabled &&
		root.textContent.includes('Free plan: add one hosted HTTPS proxy'),
		'Free accounts must offer one HTTPS proxy and explain the hosted WireGuard limit');
	click('Proxy Login');
	const tunnelSection = Array.from(root.querySelectorAll('section')).find(n => n.querySelector('h3')?.textContent === 'Subscribe through tunnel');
	assert(tunnelSection && tunnelSection.textContent.includes('Device routing is unchanged.'),
		'Subscription-only tunnel settings must be visible in Proxy Login');
	const urTunnel = Array.from(tunnelSection.querySelector('select').options).find(o => o.value === 'ur-proxy');
	assert(urTunnel && urTunnel.parentElement.tagName === 'OPTGROUP' &&
		urTunnel.parentElement.label === 'URnetwork' && urTunnel.textContent === 'China (Proxy)',
		'Subscription tunnels must use the same provider groups and server names as routing selectors');
	assert(tunnelSection.querySelector('select').options.length === servers.length + 1 &&
		Array.from(tunnelSection.querySelector('select').options).some(o => o.value === 'p1030'),
		'All saved proxy servers must remain in the subscription selector, including large catalogs');
	tunnelSection.querySelector('select').value = 'p1';
	tunnelSection.querySelector('input[type=checkbox]').checked = true;
	tunnelSection.querySelector('button').click(); await tick();
	assert(calls.some(c => c.name === 'proxy_subscription_tunnel' && c.args.id === 'p1' && c.args.enabled) &&
		state.subscription_tunnel.id === 'p1', 'Subscription tunnel selection was not saved');
	assert(!labeled('URnetwork API key'), 'URnetwork credentials must be managed in VPN Login');
	root.querySelector('.bv-page-heading .bv-route-link').click();
	assert(root.querySelector('button[aria-current="page"]')?.textContent === 'Local Network',
		'Proxy Choose routing must open Local Network');
	click('VPN Login');
	await tick();
	await choose('mullvad');
	assert(button('Sign out'), 'Saved Mullvad login was not recovered');
	for (const [provider, label] of [['azire','AzireVPN API token'], ['nord','NordVPN router login token'], ['pia','PIA password'], ['ivpn','IVPN account ID']]) {
		await choose(provider);
		assert(labeled(label)?.type === 'password', 'Missing credential field for ' + provider);
		assert(!buttons().some(b => b.textContent === 'Load servers'), 'Unsigned account can choose servers');
	}
	labeled('IVPN account ID').value = 'i-ABCD-EFGH-IJKL'; click('Sign in'); await tick();
	assert(!labeled('IVPN account ID') && labeled('Six-digit authenticator code'), 'IVPN forgot the account during its challenge');
	labeled('Six-digit authenticator code').value = '123456'; click('Sign in'); await tick();
	assert(calls.at(-1).args.confirmation === '123456' && calls.at(-1).args.secret === 'i-ABCD-EFGH-IJKL', 'IVPN challenge submitted without account');
	await choose('mysterium'); click('Start router approval'); await tick();
	assert(root.querySelector('a[href^="https://app.mysteriumvpn.com/oauth/authorize?"]'), 'Missing browser approval link');
	await choose('proton');
	assert(!buttons().some(b => b.textContent === 'Sign in') && !!root.querySelector('a[href*="account.protonvpn.com"]'), 'Proton profile flow missing');
	await choose('urnetwork');
	assert(root.querySelector('a[href="https://ur.io/app/proxies"]'), 'Missing URnetwork hosted connection setup');
	await choose('openvpn');
	assert(labeled('Type').value === 'openvpn' && labeled('Profile provider').value === 'openvpn', 'Dedicated OpenVPN form unavailable');
	await choose('mullvad');
	click('Load servers');
	await new Promise(r => setTimeout(r, 0));
	assert(button('Add matching servers (1)'), 'Bulk Mullvad location chooser unavailable');
	click('TOR Login');
	let torToggle = Array.from(root.querySelectorAll('label')).find(n => n.textContent === 'Enable TOR')?.querySelector('input');
	assert(torToggle && !torToggle.checked && button('Check Connection').disabled, 'Tor controls are not simple or start enabled without a saved exit');
	assert(root.textContent.includes('Tor updates') && root.textContent.includes('Tor SOCKS5 access') &&
		!root.textContent.includes('Allow SOCKS connections from the LAN'),
		'Tor page does not match upstream single-switch and SOCKS layout');
	assert(root.textContent.includes('Public Tor exit relay'), 'Tor exit hosting must remain on TOR Login');
	torToggle.click(); await tick();
	assert(calls.some(c => c.name === 'proxy_tor' && c.args.enabled === true) &&
		state.servers.find(s => s.kind === 'tor')?.enabled === true, 'Enable Tor did not save');
	click('Refresh status'); await tick();
	assert(calls.at(-1)?.name === 'proxy_tor_status' && root.textContent.includes('20%') &&
		Array.from(root.querySelectorAll('input[readonly]')).some(input => input.value === '192.168.1.1') &&
		Array.from(root.querySelectorAll('input[readonly]')).some(input => input.value === '100.101.102.103'),
		'Tor status must show bootstrap and separate LAN/Tailscale SOCKS endpoints');
	torToggle = Array.from(root.querySelectorAll('label')).find(n => n.textContent === 'Enable TOR')?.querySelector('input');
	torToggle.click(); await tick();
	assert(state.servers.find(s => s.kind === 'tor').enabled === false, 'Disabling Tor did not preserve the saved exit');
	click('VPN Login');
	click('Group Lists');
	assert(root.querySelector('.bv-group-columns')?.children.length === 3 &&
		root.textContent.includes('VPN Servers') && root.textContent.includes('Proxy Servers') &&
		root.textContent.includes('Add selected servers'), 'Group editor must use the OPNsense three-column layout');
	click('Proxy Login');
	assert(!buttons().some(b => b.textContent === 'Load servers'), 'Inactive VPN page is still in the DOM');
	const proxyActions = Array.from(root.querySelector('tbody tr .bv-actions')?.querySelectorAll('button') || [], b => b.textContent);
	assert(proxyActions.join('|') === 'Test|Edit|Remove', 'Proxy rows must offer Test, Edit and Remove only');
	const savedPrompt = window.prompt;
	window.prompt = () => 'Edited proxy';
	Array.from(root.querySelectorAll('tbody tr')).find(row => row.textContent.includes('Server 1'))
		.querySelector('.bv-actions button:nth-child(2)').click(); await tick();
	window.prompt = savedPrompt;
	assert(calls.some(c => c.name === 'server_edit' && c.args.id === 'p1' && c.args.name === 'Edited proxy'),
		'Proxy Edit did not save the revised name');
	assert(!root.querySelector('img'), 'Imported name became HTML');
	assert(root.textContent.includes('<img src=x onerror=alert(1)>'), 'Imported name lost its original text');
	assert(root.textContent.includes('1–30 of 1031'), 'Missing proxy pagination');
	click('Next');
	assert(root.textContent.includes('31–60 of 1031'), 'Pagination did not advance');
	const search = Array.from(root.querySelectorAll('input')).find(n => n.getAttribute('type') === 'search');
	search.value = 'Server 1030'; search.oninput();
	assert(root.textContent.includes('1–1 of 1'), 'Cannot find server past first 1000 entries');
	click('Select all filtered');
	assert(button('Remove selected (1)'), 'Filtered selection added extra servers');
	click('Test');
	await new Promise(r => setTimeout(r, 0));
	assert(calls.at(-1)?.args.id === 'p1030' && root.textContent.includes('42 ms'), 'Test used the wrong server');
	proxyProbeFails = true; click('Test'); await tick();
	assert(root.textContent.includes('Fail · Verified HTTPS request failed'), 'Completed proxy failure was not marked Fail');
	proxyProbeFails = false; proxyApiError = true; click('Test'); await tick();
	assert(root.textContent.includes('Error · Router test unavailable'), 'Proxy API error was misreported as a failed exit');
	proxyApiError = false;
	search.value = 'Server 102'; search.oninput();
	const savedServers = state.servers.slice();
	state.servers.splice(0, state.servers.length, ...savedServers.filter(s => s.kind !== 'proxy' ||
		/^Server 102(?:\d)?$/.test(s.name || '')));
	search.oninput();
	search.value = 'no matching server'; search.oninput();
	assert(button('Test All') && button('Test & Sort'), 'A search must not hide whole-catalog tests');
	search.value = 'Server 102'; search.oninput();
	bulkErrorId = 'p1024';
	const beforeBatch = calls.length;
	assert(button('Test All') && button('Test & Sort'), 'Bulk test actions differ from OPNsense');
	click('Test All');
	await new Promise(resolve => setTimeout(resolve, 100));
	const batchCalls = calls.slice(beforeBatch).filter(call => call.name === 'server_test');
	assert(batchCalls.length === 11 && peakServerTests === 4 &&
		root.textContent.includes('Tested 11 of 11 servers. 10 passed · 0 failed · 1 unverified. Order unchanged.') &&
		batchCalls.some(call => call.args.id === 'p1029') &&
		Array.from(root.querySelectorAll('tbody tr')).some(row => row.textContent.includes('Server 1024') &&
			row.textContent.includes('Error · Router test unavailable')) &&
		Array.from(root.querySelectorAll('tbody tr')).some(row => row.textContent.includes('Server 1025') &&
			row.textContent.includes('42 ms')),
		'One server error must not affect later results in a four-request batch.');
	bulkErrorId = '';
	click('Test & Sort');
	await new Promise(resolve => setTimeout(resolve, 100));
	assert(root.textContent.includes('Sorted 11 of 11 servers. 11 passed · 0 failed. Lowest latency first; failed tests last.'),
		'Test & Sort did not complete with latency ordering');
	state.servers.splice(0, state.servers.length, ...savedServers);
	click('Multi-Path Settings');
	const listHeadings = Array.from(root.querySelectorAll('section h3'), h => h.textContent);
	assert(listHeadings.indexOf('Add Multi-Path list') < listHeadings.indexOf('Saved Multi-Path lists'),
		'Saved Multi-Path lists are above the add section');
	const row = title => Array.from(root.querySelectorAll('tbody tr')).find(n => n.querySelector('strong')?.textContent === title);
	const rowAction = (title, name) => Array.from(row(title).querySelectorAll('button')).find(n => n.textContent === name);
	const chooseDestination = (title, value) => {
		const dropdown = row(title).querySelector('select');
		dropdown.focus();
		dropdown.value = value;
		dropdown.dispatchEvent(new Event('change'));
		assert(dropdown.value === value, title + ' destination unavailable: ' + value);
	};
	const fixedRows = Array.from(root.querySelectorAll('tbody tr')).slice(0, 4).map(n => n.querySelector('strong')?.textContent);
	assert(fixedRows.join('|') === 'China Rules|Youtube + (TV & Music)|Apple|Google' &&
		rowAction('China Rules', 'Save').disabled,
		'China, YouTube, Apple, and Google must be the first four fixed Multi-Path services');
	for (const title of fixedRows) {
		assert(rowAction(title, 'Test') &&
			(rowAction(title, 'Update') || rowAction(title, 'Get Rules')) &&
			rowAction(title, 'Download') &&
			row(title).querySelector('details summary')?.textContent === 'Details' &&
			rowAction(title, 'Edit') && !rowAction(title, 'Remove'),
			'Every managed Multi-Path service needs Test, Edit, Update, Download and Details');
	}
	rowAction('Apple', 'Update').click(); await tick();
	rowAction('Google', 'Update').click(); await tick();
	assert(calls.some(c => c.name === 'apple_update') && calls.some(c => c.name === 'google_update'),
		'Apple and Google Update must request their repository base lists.');
	assert(rowAction('Netflix', 'Edit') && rowAction('Netflix', 'Remove') && !rowAction('Netflix', 'Update'),
		'Netflix must behave as a normal editable and removable Multi-Path list.');
	rowAction('China Rules', 'Edit').click(); await tick();
	const managedBoxes = Array.from(root.querySelectorAll('textarea'));
	assert(managedBoxes.length === 2 && root.textContent.includes('Exclude exact base entries'),
		'Editing a managed list must expose additions and exact exclusions.');
	managedBoxes[0].value = 'extra.cn'; managedBoxes[1].value = 'example.cn';
	click('Save edits'); await tick();
	assert(calls.some(c => c.name === 'list_save' && c.args.id === china.id &&
		c.args.include[0] === 'extra.cn' && c.args.exclude[0] === 'example.cn'),
		'Built-in list edits were not saved as persistent additions and exclusions.');
	chooseDestination('China Rules', 'p1030');
	rowAction('China Rules', 'Save').click();
	assert(root.textContent.includes('Get the managed rules before assigning'), 'Missing China snapshot was silently assigned');
	const originalFetch = window.fetch;
	window.fetch = async url => ({ ok: true, url, json: async () => url.includes('/commits/')
		? { sha: 'a'.repeat(40) } : { encoding: 'base64', content: btoa(url.includes('manifest.json') ? '{}' : 'snapshot') } });
	rowAction('China Rules', 'Get Rules').click(); await tick();
	window.fetch = originalFetch;
	assert(calls.at(-1)?.name === 'china_import' && calls.at(-1).args.manifest === '{}' &&
		calls.at(-1).args.snapshot === btoa('snapshot'), 'Router DNS failure did not use the pinned browser snapshot');
	assert(row('China Rules').querySelector('.bv-list-meta').textContent === '46.5K entries' &&
		row('China Rules').querySelector('details').textContent.includes('45,000 domains') &&
		row('China Rules').querySelector('details').textContent.includes('example.com') && rowAction('China Rules', 'Update'),
		'Compact China count, source details or update control missing');
	state.china.error = 'Snapshot download timed out'; page.data = state; page.redraw();
	assert(row('China Rules').querySelector('.bv-list-meta').textContent === '46.5K entries · Update failed' &&
		row('China Rules').querySelector('details').textContent.includes('previous rules kept: Snapshot download timed out'),
		'Failed update hid the retained China snapshot or its error');
	delete state.china.error; page.data = state; page.redraw();
	assert(row('China Rules').querySelector('select').value === 'p1030', 'Downloading China rules lost the pending exit');
	rowAction('China Rules', 'Save').click(); await tick();
	assert(calls.some(c => c.name === 'list_destination' && c.args.id === china.id && c.args.server === 'p1030'), 'China exit was not saved');
	assert(rowAction('China Rules', 'Save').disabled, 'Saved destination still looks pending');
	rowAction('China Rules', 'Test').click(); await tick();
	assert(calls.at(-1)?.name === 'server_test' && calls.at(-1)?.args.id === 'p1030' && row('China Rules').textContent.includes('42 ms'), 'China ping used wrong exit');
	chooseDestination('China Rules', 'direct'); rowAction('China Rules', 'Save').click(); await tick();
	assert(rowAction('China Rules', 'Test').disabled, 'Bypass should have no upstream test target');
	chooseDestination('China Rules', ''); rowAction('China Rules', 'Save').click(); await tick();
	assert(china.server === '', 'Could not unassign China');
	const reads = calls.filter(c => c.name === 'list_get').length;
	chooseDestination('British TV', 'p1030'); listOverlapFails = true;
	rowAction('British TV', 'Save').click(); await tick();
	assert(root.querySelector('.bv-message details summary')?.textContent === 'Details' &&
		root.querySelector('.bv-message details').textContent.includes('British TV entry .uk overlaps Netflix entry netflix.co.uk') &&
		custom.server === '', 'A rejected Multi-Path save must identify the exact overlapping entries.');
	chooseDestination('British TV', 'blocked'); dropDestinationResponse = true;
	rowAction('British TV', 'Save').click(); await tick();
	assert(custom.server === 'blocked' && row('British TV').querySelector('select').value === 'blocked' &&
		rowAction('British TV', 'Save').disabled && root.textContent.includes('Destination saved') &&
		calls.filter(c => c.name === 'list_get').length === reads,
		'An interrupted save did not recover the committed destination from status');
	rowAction('British TV', 'Edit').click(); await tick();
	assert(root.querySelector('textarea').value.includes('channel4.com'), 'Saved list entries unavailable');
	click('Cancel edit');
	const presets = Array.from(root.querySelectorAll('select')).find(select => Array.from(select.options).some(option => option.value === 'Hulu'));
	assert(Array.from(presets.options).map(option => option.textContent).join('|') === 'Custom list|Hulu|WhatsApp',
		'Only Hulu and WhatsApp should appear as custom list presets');
	presets.value = 'WhatsApp'; presets.onchange();
	assert(root.querySelector('textarea').value.includes('whatsapp.net') &&
		root.querySelector('textarea').value.includes('wa.me'), 'WhatsApp preset domains missing');
	presets.value = 'Hulu'; presets.onchange();
	const contents = root.querySelector('textarea');
	assert(contents.value.includes('hulustream.com'), 'Preset domains missing');
	contents.value += '\n203.0.113.5, .cn';
	click('Save list'); await tick();
	const savedList = calls.filter(c => c.name === 'list_save').at(-1)?.args;
	assert(savedList?.name === 'Hulu' && savedList.server === '' && savedList.domains.includes('*.cn') && savedList.cidrs.includes('203.0.113.5'), 'Saving mixed domains and IPs before assigning an exit failed');
	click('System Settings');
	assert(root.textContent.includes('BlankNetworks/BlankiStoreOS release') &&
		!root.textContent.includes('BlankNetworks/OPNSenseBlankVPN main'),
		'System Settings must show package updates without duplicating China Rules');
	let appearancePreview = labeled('Appearance');
	assert(Array.from(appearancePreview.options).some(option => option.value === 'lookout') &&
		!root.querySelector('.bv-lookout-preview'), 'Lookout preview must be opt-in from Appearance');
	appearancePreview.value = 'lookout'; appearancePreview.onchange();
	assert(root.querySelector('.bv-lookout-preview iframe')?.getAttribute('sandbox') === 'allow-scripts' &&
		root.querySelector('.bv-lookout-preview iframe')?.getAttribute('src') ===
			'blankvpn/lookout-preview.html' &&
		root.textContent.includes('sample data') && !root.textContent.includes('Back up and restore') &&
		window.localStorage.getItem('blankvpn-appearance') === 'lookout',
		'Appearance must show the sandboxed sample-data preview');
	appearancePreview = labeled('Appearance');
	appearancePreview.value = 'system'; appearancePreview.onchange();
	assert(!root.querySelector('.bv-lookout-preview') && root.textContent.includes('Package version fixture'),
		'Leaving the visual preview must restore the working System Settings page');
	assert(!buttons().some(b => b.textContent === 'Check Tor packages'), 'Tor updates still appear on System Settings');
	click('TOR Login');
	assert(root.textContent.includes('configured iStoreOS feeds'), 'Native Tor update source is not identified');
	click('Check for updates'); await tick();
	assert(calls.at(-1)?.name === 'tor_update_check' && button('Install Tor update'),
		'Tor package check did not expose the native feed update');
	for (const name of ['TOR Login', 'Group Lists', 'Multi-Path Settings', 'Local Network', 'Tailscale Network', 'System Settings', 'VPN Login']) click(name);
	click('Local Network');
	assert(!root.textContent.includes('wan (eth1)'), 'WAN offered as managed LAN');
	const localHeadings = Array.from(root.querySelectorAll('section h3'), h => h.textContent);
	assert(localHeadings.indexOf('Local routing') < localHeadings.indexOf('Default Connection') &&
		localHeadings.indexOf('Default Connection') < localHeadings.indexOf('Devices and routing rules') &&
		!localHeadings.includes('Saved device rules') && !localHeadings.includes('Devices seen on the LAN'),
		'Local Network still splits discovery and saved rules');
	const fallback = Array.from(root.querySelectorAll('section')).find(s => s.querySelector('h3')?.textContent === 'Default Connection');
	const fallbackMode = fallback.querySelector('select');
	fallbackMode.value = 'full'; fallbackMode.onchange();
	fallback.querySelectorAll('select')[1].value = 'p1030';
	fallback.querySelector('.bv-actions button').click(); await tick();
	assert(calls.at(-1)?.name === 'default_connection_save' && calls.at(-1)?.args.mode === 'full' &&
		calls.at(-1)?.args.server === 'p1030', 'Default Connection did not save the selected exit');
	const savedDefault = Array.from(root.querySelectorAll('section')).find(s => s.querySelector('h3')?.textContent === 'Default Connection');
	savedDefault.querySelector('select').value = 'multipath'; savedDefault.querySelector('select').onchange();
	savedDefault.querySelector('.bv-actions button').click(); await tick();
	assert(state.default_connection.mode === 'multipath' &&
		Array.from(root.querySelectorAll('section')).find(s => s.querySelector('h3')?.textContent === 'Default Connection').querySelector('select').value === 'multipath',
		'Saved Multi-Path Default Connection was reset on dashboard refresh');
	state.network.enabled = true;
	state.discovered.push({ name: 'Deeper Air', ip: '192.168.1.44', mac: '02:00:00:00:00:44', interface: 'lan' });
	state.devices.push({ id: 'named-device', name: 'Deeper Air', interface: 'lan', ip: '192.168.1.44',
		mac: '02:00:00:00:00:44', mode: 'inherit' });
	page.data = state; page.redraw();
	const namedRow = Array.from(root.querySelectorAll('tbody tr')).find(tr => tr.textContent.includes('Deeper Air'));
	assert(namedRow?.textContent.includes('Multi-Path · Default Connection') &&
		namedRow?.textContent.includes('Multi-Path'),
		'Naming a new device must preserve and display the saved Multi-Path Default Connection');
	state.devices.pop(); state.discovered.pop(); state.network.enabled = false;
	page.data = state; page.redraw();
	state.devices.push({ id: 'phone-rule', name: 'Phone', interface: 'lan', ip: '192.168.1.9',
		mac: '02:00:00:00:00:01', mode: 'full', server: 'p1030', kill_switch: true });
	page.data = state; page.redraw();
	assert(Array.from(root.querySelectorAll('tbody tr')).filter(tr => tr.textContent.includes('Phone')).length === 1 &&
		root.textContent.includes('Server 1030'), 'Saved device and discovery appear as duplicate rows');
	const localDevice = Array.from(root.querySelectorAll('section')).find(s =>
		s.querySelector('h3')?.textContent === 'Devices and routing rules');
	assert(Array.from(localDevice.querySelectorAll('thead th'), th => th.textContent).join('|') ===
		'Device|Address|Availability|Server|Routing|Torrent Mode|Kill Switch|Settings' &&
		localDevice.querySelector('table').classList.contains('bv-device-table') &&
		getComputedStyle(localDevice.querySelector('thead th:last-child')).textAlign === 'center' &&
		getComputedStyle(localDevice.querySelector('tbody td:last-child .bv-actions')).justifyContent === 'center' &&
		[2, 5, 6].every(i => getComputedStyle(localDevice.querySelector('thead tr').children[i]).textAlign === 'center' &&
			getComputedStyle(localDevice.querySelector('tbody tr').children[i]).textAlign === 'center'),
		'Local device columns are not aligned with their settings');
	localDevice.querySelector('.bv-mode-help-link').click();
	assert(localDevice.querySelector('dialog').open && localDevice.querySelector('dialog').textContent.includes('Bypass and Multi-Path lists are ignored') &&
		localDevice.querySelector('dialog').textContent.includes('public IPv6 is blocked'),
		'Torrent Mode help must explain that bypass is disabled');
	localDevice.querySelector('dialog button').click();
	const torrentToggle = Array.from(localDevice.querySelectorAll('tbody tr')).find(tr =>
		tr.textContent.includes('Phone')).querySelector('input[type=checkbox]');
	assert(torrentToggle && !torrentToggle.disabled && !torrentToggle.checked,
		'Torrent Mode is unavailable for a saved All traffic device');
	const killToggle = Array.from(localDevice.querySelectorAll('tbody tr')).find(tr =>
		tr.textContent.includes('Phone')).querySelectorAll('input[type=checkbox]')[1];
	assert(killToggle?.checked && !killToggle.disabled, 'Kill Switch is not editable in the device row');
	killToggle.checked = false; killToggle.onchange(); await tick();
	assert(calls.at(-1)?.name === 'device_save' && calls.at(-1).args.kill_switch === false,
		'Inline Kill Switch did not save its new state');
	const refreshedTorrent = Array.from(root.querySelectorAll('section')).find(s =>
		s.querySelector('h3')?.textContent === 'Devices and routing rules')
		.querySelector('tbody tr input[type=checkbox]');
	refreshedTorrent.checked = true; refreshedTorrent.onchange(); await tick();
	assert(calls.at(-1)?.name === 'device_save' && calls.at(-1).args.torrent_mode === true &&
		calls.at(-1).args.kill_switch === true, 'Torrent Mode did not save with Kill Switch');
	state.devices.pop(); page.data = state; page.redraw();
	click('Tailscale Network');
	const tailDevice = Array.from(root.querySelectorAll('section')).find(s =>
		s.querySelector('h3')?.textContent === 'Devices and routing rules');
	assert(Array.from(tailDevice.querySelectorAll('thead th'), th => th.textContent).join('|') ===
		'Device|Address|Availability|Server|Routing|Torrent Mode|Kill Switch|Settings' &&
		tailDevice.querySelector('table').classList.contains('bv-device-table') &&
		getComputedStyle(tailDevice.querySelector('thead th:last-child')).textAlign === 'center' &&
		[5, 6].every(i => getComputedStyle(tailDevice.querySelector('thead tr').children[i]).textAlign === 'center'),
		'Tailscale device columns differ from Local Network');
	click('Local Network');
	click('Assign');
	assert(root.textContent.includes('Add device rule'), 'Device editor failed to open');
	const localRouting = Array.from(root.querySelectorAll('section')).find(s => s.querySelector('h3')?.textContent === 'Local routing');
	const modeField = Array.from(localRouting.querySelectorAll('label')).find(n => n.textContent.startsWith('Routing mode'));
	assert(modeField && modeField.parentNode.parentNode.hidden, 'Whole-network controls visible in device-only mode');
	if (typeof window.getComputedStyle === 'function') {
		assert(window.getComputedStyle(modeField.parentNode.parentNode).display === 'none', 'Theme revealed hidden policy fields');
	}
	click('Save and Enable VPN');
	await new Promise(r => setTimeout(r, 0));
	assert(calls.at(-1)?.name === 'network_save' && calls.at(-1)?.args.enabled === true, 'Enable did not persist');
	assert(root.textContent.includes('Routing enabled.'), 'Missing enable confirmation');
	// A confirmed edit must release the page even when a large status snapshot is still in flight.
	const statusRPC = transport.status, replies = [];
	transport.status = () => new Promise(resolve => replies.push(resolve));
	await page.mutate('server_edit', { id:'p1030', name:'Renamed A' }, 'Server renamed.');
	assert(replies.length === 1 && !root.inert && page.data.servers.find(s => s.id === 'p1030').name === 'Renamed A',
		'Confirmed name was hidden behind the status refresh');
	const firstStatus = page.data;
	await page.mutate('server_edit', { id:'p1030', name:'Renamed B' }, 'Server renamed.');
	assert(replies.length === 2, 'Second edit waited for background status');
	const latestStatus = page.data;
	replies[1](latestStatus);
	replies[0](firstStatus);
	await new Promise(resolve => setTimeout(resolve, 0));
	assert(page.data === latestStatus, 'Earlier status overwrote the last confirmed edit');
	transport.status = statusRPC;
	writable = false;
	root.remove();
	const readOnly = page.render(await page.load());
	document.body.appendChild(readOnly);
	for (const nav of Array.from(readOnly.querySelector('nav').querySelectorAll('button'))) {
		// Each tab navigation recreates its controls. Select the current live button.
		Array.from(readOnly.querySelector('nav').querySelectorAll('button')).find(b => b.textContent === nav.textContent).click();
		assert(!readOnly.querySelector('form'), 'Read-only user can edit ' + nav.textContent);
	}
	writable = true;
	document.documentElement.lang = 'zh-CN';
	readOnly.remove();
	const chinese = page.render(await page.load());
	document.body.appendChild(chinese);
	assert(chinese.querySelector('.bv-tabs button')?.textContent === 'VPN 登录' &&
		Array.from(chinese.querySelectorAll('.bv-tabs button')).some(b => b.textContent === '系统设置') &&
		Array.from(chinese.querySelectorAll('section h3')).some(h => h.textContent.startsWith('VPN 服务') &&
			h.querySelector('.bv-route-link')?.textContent === '（选择路由）'),
		'Simplified Chinese dashboard labels did not follow the LuCI language');
	Array.from(chinese.querySelectorAll('.bv-tabs button')).find(b => b.textContent === '系统设置').click();
	assert(Array.from(chinese.querySelectorAll('section h3')).some(h => h.textContent === '软件包更新'),
		'Chinese update route did not open System Settings');
	assert(!chinese.textContent.includes('中国规则快照') && !chinese.textContent.includes('China Rules snapshot'),
		'China Rules snapshot must stay in Multi-Path');
	const appearance = Array.from(chinese.querySelectorAll('label')).find(n => n.textContent.startsWith('外观'))?.querySelector('select');
	assert(appearance, 'Chinese appearance control is missing');
	assert(Array.from(appearance.options).some(option => option.value === 'lookout' &&
		option.textContent === 'Lookout 视觉预览（示例数据）'),
		'Chinese Appearance options must identify the sample-data preview');
	appearance.value = 'night'; appearance.onchange();
	assert(window.getComputedStyle(chinese).backgroundColor === 'rgb(16, 23, 37)', 'Night palette was not applied');
	const actionButtons = Array.from(chinese.querySelectorAll('.bv-actions button')).filter(b => b.getClientRects().length);
	for (let i = 0; i < actionButtons.length; i++) {
		const a = actionButtons[i].getBoundingClientRect();
		assert(a.height >= 30 && a.width >= 20, 'Action button is clipped or too small');
		for (let j = i + 1; j < actionButtons.length; j++) {
			if (actionButtons[i].parentElement !== actionButtons[j].parentElement) continue;
			const b = actionButtons[j].getBoundingClientRect();
			assert(a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top,
				'Action buttons overlap at this viewport');
		}
	}
	assert(document.documentElement.scrollWidth <= window.innerWidth + 2, 'Dashboard overflows the viewport');
	return true;
}

if (require.main === module) {
	const binary = process.argv[2] || 'google-chrome';
	const viewport = process.argv[3] || '1440,900';
	const source = fs.readFileSync(path.join(__dirname, '../files/www/luci-static/resources/view/blankvpn/dashboard.js'), 'utf8');
	const localeSource = fs.readFileSync(path.join(__dirname, '../files/www/luci-static/resources/blankvpn/locale.js'), 'utf8');
	const css = fs.readFileSync(path.join(__dirname, '../files/www/luci-static/resources/blankvpn/dashboard.css'), 'utf8');
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blankvpn-luci-'));
	try {
		const html = path.join(dir, 'dashboard.html');
		const script = '(' + runChecks.toString() + ')(' + JSON.stringify(source) + ',' + JSON.stringify(localeSource) + ').then(()=>document.body.setAttribute("data-result","pass"),error=>{document.body.textContent=error.stack;document.body.setAttribute("data-result","fail");});';
		fs.writeFileSync(html, '<!doctype html><html><head><style>' + css + '</style></head><body><script>' + script.replace(/<\/script/gi, '<\\/script') + '</script></body></html>');
		const result = spawnSync(binary, ['--headless', '--disable-gpu', '--no-sandbox', '--no-first-run', '--no-default-browser-check',
			'--user-data-dir=' + path.join(dir, 'profile'), '--window-size=' + viewport,
			'--virtual-time-budget=5000', '--dump-dom', pathToFileURL(html).href], { encoding: 'utf8', timeout: 30000 });
		if (result.status !== 0 || !result.stdout.includes('<body data-result="pass">')) {
			const text = result.stdout?.match(/<body data-result="fail">([^<]*)/);
			throw Error(text?.[1] || result.stdout?.slice(-1200) || result.error ||
				result.stderr?.slice(-800) || 'Dashboard smoke test failed');
		}
		console.log('Passed dashboard navigation, pagination, safe text, device assignment, enable and read-only ACL tests.');
	} finally { fs.rmSync(dir, { recursive: true, force: true }); }
}
module.exports = { runChecks };
