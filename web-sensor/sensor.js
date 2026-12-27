// One log line per request, with only what detection needs.
// Never written: passwords, login tokens, cookies, other body values.
import crypto from 'crypto';

const MAX = 2000;
const SECRET_PARAMS = /([?&](?:current|new|repeat|password|passwordRepeat|token|access_token)=)[^&#]*/gi;

function text(value) {
    return typeof value === 'string' ? value.slice(0, MAX) : '';
}

function decode(part) {
    try {
        return JSON.parse(Buffer.from(part || '', 'base64url').toString()) || {};
    } catch (e) {
        return {};
    }
}

function parse(body, type) {
    if (!body) return {};
    try {
        const data = JSON.parse(body);
        return data && typeof data === 'object' ? data : {};
    } catch (e) {
        if (!/urlencoded/i.test(type || '')) return {};
    }
    const out = {};
    body.split('&').forEach(function (pair) {
        const at = pair.indexOf('=');
        if (at < 1) return;
        try {
            out[decodeURIComponent(pair.slice(0, at))] = decodeURIComponent(pair.slice(at + 1).replace(/\+/g, ' '));
        } catch (e) { /* broken encoding: not a field */ }
    });
    return out;
}

function line(r) {
    const v = r.variables, h = r.headersIn;
    const header = (h['Authorization'] || '').replace(/^Bearer\s+/i, '');
    const cookie = ((h['Cookie'] || '').match(/(?:^|;\s*)token=([^;]+)/) || [])[1] || '';
    const token = header || cookie;
    const parts = token.split('.');
    const claims = parts.length > 1 ? decode(parts[1]).data || {} : {};
    const body = parse(v.request_body, h['Content-Type']);
    const started = (Number(v.msec) - Number(v.request_time)) * 1000;

    const web = {
        method: r.method, uri: text((v.request_uri || '').replace(SECRET_PARAMS, '$1[removed]')),
        status: Number(v.status), src_ip: v.remote_addr, host: text(h['Host']), origin: text(h['Origin']),
        // A fingerprint tells sessions apart without storing the token itself.
        session: token ? crypto.createHash('sha256').update(token).digest('hex').slice(0, 12) : '',
        auth: header ? 'header' : cookie ? 'cookie' : '',
        token_alg: parts.length > 1 ? text(decode(parts[0]).alg) : '', token_role: text(claims.role),
        run_id: text(h['X-Exercise-Run-ID']),
        fields: Object.keys(body).slice(0, 30).map(text),
        email: text(body.email), role: text(body.role), url: text(body.imageUrl),
        order: typeof body.orderLinesData === 'string' ? text(Buffer.from(body.orderLinesData, 'base64').toString()) : ''
    };
    return JSON.stringify({id: 'web-' + v.request_id, timestamp: new Date(started).toISOString(),
                           agent: {name: v.sensor_host || 'JUICESHOP'}, web: web});
}

export default {line};
