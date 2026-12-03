// Run in a browser with `node tests/dashboard.cjs /path/to/chrome`.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { pathToFileURL } = require('node:url');

async function runChecks(source) {
	const assert = (value, text) => { if (!value) throw Error(text); };
	let writable = true;
	const calls = [];
	const servers = Array.from({ length: 1031 }, (_, i) => ({
		id: 'p' + i, name: i ? 'Server ' + i : '<img src=x onerror=alert(1)>',
		kind: 'proxy', type: 'socks5', enabled: true
	}));
	const state = {
		ok: true, version: 'fixture', enabled: false, servers, subscriptions: [], groups: [],
		network: { coverage: 'devices', interfaces: ['lan'], enabled: false },
		tailscale_network: { coverage: 'devices', interfaces: ['tailscale0'], enabled: false },
		interfaces: [{ name: 'lan', device: 'br-lan' }, { name: 'wan', device: 'eth1' }],
		discovered: [{ name: 'Phone', ip: '192.168.1.9', mac: '02:00:00:00:00:01', interface: 'lan' }],
		devices: [], lists: [], tailscale: { installed: true, running: true, peers: [], ips: [] },
		relay: { enabled: false }, runtime: { enabled: false, exits: {}, errors: [] }
	};
	const transport = {
		status: async () => state,
		action: async (name, args) => {
			calls.push({ name, args });
			if (name === 'network_save') { state.enabled = args.enabled; state.network.enabled = args.enabled; state.runtime.enabled = args.enabled; }
			if(name==='provider_servers') return {ok:true,servers:[{id:'m1',name:'Montréal',country:'Canada',city:'Montréal'}]};
			if(name==='server_delete_many') return {ok:true};
			return { ok: true, latency_ms: 42 };
		}
	};
	const factory = new Function('view', 'transport', 'L', source);
	const page = factory({ extend: o => o }, transport, { hasViewPermission: () => writable, resource: p => p });
	const root = page.render(await page.load());
	document.body.appendChild(root);
	const buttons = () => Array.from(root.querySelectorAll('button'));
	const button = text => {
		const match = buttons().find(n => n.textContent === text);
		assert(match, 'Missing button: ' + text);
		return match;
	};
	const click = name => button(name).click();
	click('Load servers');
	await new Promise(r=>setTimeout(r,0));
	assert(button('Add matching servers (1)'), 'Bulk Mullvad location chooser unavailable');
	click('Proxy Login');
	assert(!buttons().some(b=>b.textContent==='Load servers'), 'Inactive VPN page is still in the DOM');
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
	for (const name of ['Tor', 'Group Lists', 'Multi-Path Settings', 'Local Network', 'Tailscale Network', 'System Settings', 'VPN Login']) click(name);
	click('Local Network');
	assert(!root.textContent.includes('wan (eth1)'), 'WAN offered as managed LAN');
	click('Assign');
	assert(root.textContent.includes('Add device rule'), 'Device editor failed to open');
	const modeField = Array.from(root.querySelectorAll('label')).find(n=>n.textContent.startsWith('Routing mode'));
	assert(modeField && modeField.parentNode.parentNode.hidden, 'Whole-network controls visible in device-only mode');
	click('Save and Enable VPN');
	await new Promise(r => setTimeout(r, 0));
	assert(calls.at(-1)?.name === 'network_save' && calls.at(-1)?.args.enabled === true, 'Enable did not persist');
	assert(root.textContent.includes('VPN routing enabled'), 'Missing enabled status');
	writable = false;
	root.remove();
	const readOnly = page.render(await page.load());
	document.body.appendChild(readOnly);
	for (const nav of Array.from(readOnly.querySelector('nav').querySelectorAll('button'))) {
		// Each tab navigation recreates its controls. Select the current live button.
		Array.from(readOnly.querySelector('nav').querySelectorAll('button')).find(b => b.textContent === nav.textContent).click();
		assert(!readOnly.querySelector('form'), 'Read-only user can edit ' + nav.textContent);
	}
	return true;
}

if (require.main === module) {
	const binary = process.argv[2] || 'google-chrome';
	const source = fs.readFileSync(path.join(__dirname, '../files/www/luci-static/resources/view/blankvpn/dashboard.js'), 'utf8');
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blankvpn-luci-'));
	try {
		const html = path.join(dir, 'dashboard.html');
		const script = '(' + runChecks.toString() + ')(' + JSON.stringify(source) + ').then(()=>document.body.setAttribute("data-result","pass"),error=>{document.body.textContent=error.stack;document.body.setAttribute("data-result","fail");});';
		fs.writeFileSync(html, '<!doctype html><html><body><script>' + script.replace(/<\/script/gi, '<\\/script') + '</script></body></html>');
		const 