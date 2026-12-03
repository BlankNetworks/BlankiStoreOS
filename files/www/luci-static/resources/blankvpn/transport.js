'use strict';
'require baseclass';
'require rpc';

var statusRPC = rpc.declare({ object:'blankvpn', method:'status', expect:{'':{}} });
var readRPC = rpc.declare({ object:'blankvpn', method:'read_part', params:['token','offset'], expect:{'':{}} });
var actionRPC = rpc.declare({ object:'blankvpn', method:'action', params:['name','args'], expect:{'':{}} });
function check(r) {
    if (!r || !r.ok) throw new Error(r && r.error || _('Invalid router response.'));
    return r;
}
async function receive(first, getPart) {
    var chunk = check(first), blocks = [], size = 0;
    while (true) {
        var bytes = Uint8Array.from(atob(chunk.data), function(c) { return c.charCodeAt(0); });
        blocks.push(bytes);
        size += bytes.length;
        if (chunk.next < 0) break;
        chunk = check(await getPart(chunk.next));
    }
    var total = new Uint8Array(size), offset = 0;
    blocks.forEach(function(bytes) { total.set(bytes, offset); offset += bytes.length; });
    return JSON.parse(new TextDecoder().decode(total));
}
return baseclass.extend({
    status: async function() {
        var first = check(await statusRPC());
        return receive(first, function(pos) { return readRPC(first.token, pos); });
    },
    action: async function(name, args) {
        args = args || {};
        var body = new TextEncoder().encode(JSON.stringify({ name:name, args:args }));
        var submitted;
        if (body.length <= 12288) {
            submitted = check(await actionRPC(name, args));
        } else {
            var token = '';
            for (var pos = 0; pos < body.length; pos += 12288) {
                var segment = body.subarray(pos, pos+12288);
                var ack = check(await actionRPC('_upload', {
                    token:token, offset:pos, data:btoa(String.fromCharCode.apply(null, segment))
                }));
                token = ack.token;
            }
            submitted = check(await actionRPC('_submit', {token:token}));
        }
        function poll(offset) { return actionRPC('_poll', {job:submitted.job,offset:offset}); }
        var timeout = Date.now() + 12*60*1000;
        while (Date.now() < timeout) {
            var reply = check(await poll(0));
            if (!reply.pending) return receive(reply, poll);
            await new Promise(function(resolve) { window.setTimeout(resolve, 600); });
        }
        throw new Error(_('Operation is still running. Refresh to see the result.'));
    }
});
