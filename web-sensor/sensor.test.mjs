// node --test web-sensor/
// Runs sensor.js in Node. nginx runs it in njs, which has the same functions for what is used here.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';

const code = readFileSync(new URL('./sensor.js', import.meta.url), 'utf8');
const {default: sensor} = await import('data:text/javascript,' + encodeURIComponent(code));

const part = x => Buffer.from(JSON.stringify(x)).toString('base64url');
const TOKEN = [part({alg: 'RS256'}), part({data: {role: 'customer', password: 'hash-in-token'}}), 'signature'].join('.');

function request(headers = {}, body = '', uri = '/rest/user/login', method = 'POST') {
    return sensor.line({method, headersIn: headers, variables: {
        request_uri: uri, status: '200', remote_addr: '172.18.0.1', msec: '1798360000.500', request_time: '0.500',
        request_body: body, request_id: 'abc', sensor_host: 'JUICESHOP'}});
}

test('passwords, tokens and cookies are never written', () => {
    const lines = [
        request({'Content-Type': 'application/json', Authorization: 'Bearer ' + TOKEN}, '{"email":"a@b.c","password":"S3cret-pass"}'),
        request({'Content-Type': 'application/x-www-form-urlencoded', Cookie: 'x=S3cret-cookie; token=' + TOKEN}, 'email=a%40b.c&password=S3cret-pass'),
        request({Authorization: 'Basic S3cret-basic'}, 'S3cret-raw'),
        request({}, '', '/rest/user/change-password?current=S3cret-old&new=S3cret-new&repeat=S3cret-new', 'GET'),
    ];
    for (const line of lines) {
        assert.doesNotMatch(line, /S3cret|signature|hash-in-token/);
        assert.ok(!line.includes(TOKEN.split('.')[1]));
        assert.ok(!line.includes('\n'));
    }
    assert.deepEqual(JSON.parse(lines[0]).web.fields, ['email', 'password']);
    assert.match(JSON.parse(lines[3]).web.uri, /current=\[removed\]&new=\[removed\]/);
});

test('what detection needs is written', () => {
    const {id, timestamp, agent, web} = JSON.parse(request({Authorization: 'Bearer ' + TOKEN, 'X-Exercise-Run-ID': 'RUN-2026-001'},
        '{"role":"admin","email":"\' OR 1=1--"}', '/api/Users/?q=%27--'));
    assert.deepEqual([id, timestamp, agent.name], ['web-abc', new Date(1798360000000).toISOString(), 'JUICESHOP']);
    assert.deepEqual([web.token_alg, web.token_role, web.auth, web.role, web.email, web.uri, web.run_id],
        ['RS256', 'customer', 'header', 'admin', "' OR 1=1--", '/api/Users/?q=%27--', 'RUN-2026-001']);
    assert.match(web.session, /^[0-9a-f]{12}$/);
});

test('broken input still gives a line', () => {
    for (const [headers, body] of [[{Authorization: 'Bearer a.b.c'}, '{broken'], [{Cookie: 'token=%%%'}, '[1,2]'],
        [{'Content-Type': 'application/x-www-form-urlencoded'}, '%E0%A4%A=1&&=2'], [{}, 'null'], [{}, undefined]]) {
        assert.equal(JSON.parse(request(headers, body)).web.status, 200);
    }
});
