// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from 'vitest';
import { MAX_BODY_BYTES, handle, keyFor, type Bucket, type Env } from './handler';

const PASSWORD = 'FAKE_PW_NOT_A_SECRET';
const AUTH = `Basic ${btoa(`typvia:${PASSWORD}`)}`;

/** A bucket in memory that honours the two preconditions the way R2 does. */
function memoryBucket(): Bucket & { size: () => number } {
  const files = new Map<string, { bytes: ArrayBuffer; version: number }>();
  const etag = (version: number) => `"v${String(version)}"`;
  return {
    size: () => files.size,
    get: (key) => {
      const file = files.get(key);
      if (file === undefined) return Promise.resolve(null);
      return Promise.resolve({
        httpEtag: etag(file.version),
        arrayBuffer: () => Promise.resolve(file.bytes),
      });
    },
    put: (key, value, options) => {
      const held = files.get(key);
      const ifNoneMatch = options?.onlyIf?.get('If-None-Match');
      const ifMatch = options?.onlyIf?.get('If-Match');
      if (ifNoneMatch === '*' && held !== undefined) return Promise.resolve(null);
      if (ifMatch != null && (held === undefined || etag(held.version) !== ifMatch)) {
        return Promise.resolve(null);
      }
      const version = (held?.version ?? 0) + 1;
      files.set(key, { bytes: value, version });
      return Promise.resolve({ httpEtag: etag(version) });
    },
    delete: (key) => {
      files.delete(key);
      return Promise.resolve();
    },
  };
}

function setup(overrides: Partial<Env> = {}) {
  const bucket = memoryBucket();
  const env: Env = { BUCKET: bucket, WEBDAV_PASSWORD: PASSWORD, ...overrides };
  const call = (
    method: string,
    path: string,
    init: { body?: string; headers?: Record<string, string>; auth?: string | null } = {},
  ) => {
    const headers = new Headers(init.headers);
    if (init.auth !== null) headers.set('Authorization', init.auth ?? AUTH);
    return handle(
      new Request(`https://sync.example.test${path}`, {
        method,
        headers,
        ...(init.body === undefined ? {} : { body: init.body }),
      }),
      env,
    );
  };
  return { bucket, call };
}

describe('the sync storage endpoint', () => {
  it('stores a file and hands it back with its tag', async () => {
    const { call } = setup();
    const put = await call('PUT', '/typvia-sync/a/head.json', { body: 'sealed-bytes' });
    expect(put.status).toBe(201);
    const get = await call('GET', '/typvia-sync/a/head.json');
    expect(get.status).toBe(200);
    expect(await get.text()).toBe('sealed-bytes');
    expect(get.headers.get('ETag')).toBe(put.headers.get('ETag'));
    expect(get.headers.get('Cache-Control')).toBe('no-store');
  });

  it('answers 404 for a file that is not there', async () => {
    const { call } = setup();
    expect((await call('GET', '/typvia-sync/missing')).status).toBe(404);
  });

  it('lets a name be claimed once and only once', async () => {
    const { call } = setup();
    const claim = { body: 'first', headers: { 'If-None-Match': '*' } };
    expect((await call('PUT', '/typvia-sync/claim', claim)).status).toBe(201);
    const second = await call('PUT', '/typvia-sync/claim', {
      body: 'second',
      headers: { 'If-None-Match': '*' },
    });
    expect(second.status).toBe(412);
    expect(await (await call('GET', '/typvia-sync/claim')).text()).toBe('first');
  });

  it('replaces a shared file only for the writer who saw its latest version', async () => {
    const { call } = setup();
    const first = await call('PUT', '/typvia-sync/devices.json', { body: 'one' });
    const seen = first.headers.get('ETag') ?? '';
    const update = await call('PUT', '/typvia-sync/devices.json', {
      body: 'two',
      headers: { 'If-Match': seen },
    });
    expect(update.status).toBe(201);
    const stale = await call('PUT', '/typvia-sync/devices.json', {
      body: 'three',
      headers: { 'If-Match': seen },
    });
    expect(stale.status).toBe(412);
    expect(await (await call('GET', '/typvia-sync/devices.json')).text()).toBe('two');
  });

  it('deletes, and deleting again is not a failure', async () => {
    const { call } = setup();
    await call('PUT', '/typvia-sync/mail/1', { body: 'x' });
    expect((await call('DELETE', '/typvia-sync/mail/1')).status).toBe(204);
    expect((await call('DELETE', '/typvia-sync/mail/1')).status).toBe(204);
    expect((await call('GET', '/typvia-sync/mail/1')).status).toBe(404);
  });

  it('accepts folder creation without storing anything', async () => {
    const { bucket, call } = setup();
    expect((await call('MKCOL', '/typvia-sync')).status).toBe(201);
    expect((await call('MKCOL', '/typvia-sync/')).status).toBe(201);
    expect(bucket.size()).toBe(0);
  });

  it('refuses everything without the right name and password', async () => {
    const { bucket, call } = setup();
    const wrong = [
      null,
      'Bearer something',
      'Basic not-base64!',
      `Basic ${btoa('typvia')}`,
      `Basic ${btoa('typvia:WRONG_FAKE_PASSWORD')}`,
      `Basic ${btoa(`someone:${PASSWORD}`)}`,
    ];
    for (const auth of wrong) {
      const response = await call('PUT', '/typvia-sync/x', { body: 'x', auth });
      expect(response.status).toBe(401);
      expect(response.headers.get('WWW-Authenticate')).toContain('Basic');
    }
    expect(bucket.size()).toBe(0);
  });

  it('takes a password that contains a colon', async () => {
    const password = 'FAKE:PW:WITH:COLONS';
    const { call } = setup({ WEBDAV_PASSWORD: password });
    const auth = `Basic ${btoa(`typvia:${password}`)}`;
    expect((await call('PUT', '/typvia-sync/x', { body: 'x', auth })).status).toBe(201);
  });

  it('follows a username other than the default when one is set', async () => {
    const { call } = setup({ WEBDAV_USERNAME: 'reader' });
    const auth = `Basic ${btoa(`reader:${PASSWORD}`)}`;
    expect((await call('GET', '/typvia-sync/x', { auth })).status).toBe(404);
    expect((await call('GET', '/typvia-sync/x')).status).toBe(401);
  });

  it('stays shut while no real password is configured', async () => {
    for (const password of [undefined, '', 'short']) {
      const { bucket, call } = setup({ WEBDAV_PASSWORD: password });
      const auth = `Basic ${btoa(`typvia:${password ?? ''}`)}`;
      const response = await call('PUT', '/typvia-sync/x', { body: 'x', auth });
      expect(response.status).toBe(503);
      expect(bucket.size()).toBe(0);
    }
  });

  it('refuses a file past the size limit', async () => {
    const { bucket, call } = setup();
    const response = await call('PUT', '/typvia-sync/big', {
      body: 'x'.repeat(MAX_BODY_BYTES + 1),
    });
    expect(response.status).toBe(413);
    expect(bucket.size()).toBe(0);
  });

  it('refuses methods the protocol does not use', async () => {
    const { call } = setup();
    for (const method of ['POST', 'PROPFIND', 'MOVE', 'PATCH']) {
      expect((await call(method, '/typvia-sync/x')).status).toBe(405);
    }
  });

  it('describes itself to a client that asks first', async () => {
    const { call } = setup();
    const response = await call('OPTIONS', '/', { auth: null });
    expect(response.status).toBe(204);
    expect(response.headers.get('DAV')).toBe('1');
  });
});

describe('request paths', () => {
  it('become bucket keys as written', () => {
    expect(keyFor('/typvia-sync/acct/dev/0001.rec')).toBe('typvia-sync/acct/dev/0001.rec');
    expect(keyFor('/typvia-sync/.probe-abc')).toBe('typvia-sync/.probe-abc');
    expect(keyFor('//typvia-sync/')).toBe('typvia-sync');
  });

  it('are refused when they could reach outside or name nothing', () => {
    for (const path of [
      '/',
      '',
      '/a/../b',
      '/a/./b',
      '/a//b',
      '/%2e%2e/secret',
      '/a%00b',
      '/a b',
      '/a?b',
      '/%E0%A4%A',
      `/${'a'.repeat(513)}`,
    ]) {
      expect(keyFor(path), path).toBeNull();
    }
  });
});
