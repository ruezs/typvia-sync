// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0

/**
 * A WebDAV endpoint for Typvia sync, as one Cloudflare Worker over one R2
 * bucket.
 *
 * It is not a general WebDAV server. Typvia's sync needs five things of its
 * storage — read a file, write one, write one only if it is not there yet,
 * write one only if it has not changed, delete one — and this answers
 * exactly those. There is no listing and no moving, because the protocol
 * never asks for either.
 *
 * Everything stored here was sealed on a device before it left it. The
 * Worker holds no key and never looks inside a body; the password below
 * decides who may store bytes, not who may read snippets.
 */

/** The part of an R2 object this Worker uses. */
export interface StoredObject {
  httpEtag: string;
  arrayBuffer?: () => Promise<ArrayBuffer>;
}

/** The part of an R2 bucket this Worker uses. */
export interface Bucket {
  get(key: string): Promise<StoredObject | null>;
  /** Resolves to `null` when `onlyIf` did not hold and nothing was written. */
  put(
    key: string,
    value: ArrayBuffer,
    options?: { onlyIf?: Headers },
  ): Promise<StoredObject | null>;
  delete(key: string): Promise<void>;
}

export interface Env {
  BUCKET: Bucket;
  /** Defaults to `typvia`. */
  WEBDAV_USERNAME?: string | undefined;
  /** Required. Without it every request is refused. */
  WEBDAV_PASSWORD?: string | undefined;
}

/** Largest file accepted. A sealed sync record is far smaller. */
export const MAX_BODY_BYTES = 8 * 1024 * 1024;

const DEFAULT_USERNAME = 'typvia';
/** Shortest password accepted as configured at all. */
const MIN_PASSWORD_LENGTH = 12;
const MAX_KEY_LENGTH = 512;
const KEY_PATTERN = /^[A-Za-z0-9._/-]+$/;

function reply(status: number, headers: Record<string, string> = {}): Response {
  return new Response(null, { status, headers: { 'Cache-Control': 'no-store', ...headers } });
}

async function digest(text: string): Promise<Uint8Array> {
  const bytes = new TextEncoder().encode(text);
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

/**
 * Compares two strings without the time taken depending on where they first
 * differ: both are hashed, so the lengths compared are equal, and every byte
 * is looked at.
 */
async function sameText(given: string, expected: string): Promise<boolean> {
  const [a, b] = await Promise.all([digest(given), digest(expected)]);
  let difference = 0;
  for (let index = 0; index < a.length; index += 1) {
    difference |= (a[index] ?? 0) ^ (b[index] ?? 0);
  }
  return difference === 0;
}

async function authorised(request: Request, env: Env): Promise<boolean> {
  const header = request.headers.get('Authorization') ?? '';
  if (!header.startsWith('Basic ')) return false;
  let decoded: string;
  try {
    decoded = atob(header.slice('Basic '.length).trim());
  } catch {
    return false;
  }
  const split = decoded.indexOf(':');
  if (split < 0) return false;
  const username = env.WEBDAV_USERNAME ?? DEFAULT_USERNAME;
  // Both halves are always compared, so a wrong name costs the same as a
  // wrong password.
  const [nameOk, passwordOk] = await Promise.all([
    sameText(decoded.slice(0, split), username),
    sameText(decoded.slice(split + 1), env.WEBDAV_PASSWORD ?? ''),
  ]);
  return nameOk && passwordOk;
}

/** The bucket key for a request path, or `null` for a path this refuses. */
export function keyFor(pathname: string): string | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  const key = decoded.replace(/^\/+/, '').replace(/\/+$/, '');
  if (key === '' || key.length > MAX_KEY_LENGTH || !KEY_PATTERN.test(key)) return null;
  const segments = key.split('/');
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    return null;
  }
  return key;
}

async function read(env: Env, key: string): Promise<Response> {
  const found = await env.BUCKET.get(key);
  if (found === null || found.arrayBuffer === undefined) return reply(404);
  return new Response(await found.arrayBuffer(), {
    status: 200,
    headers: {
      ETag: found.httpEtag,
      'Content-Type': 'application/octet-stream',
      'Cache-Control': 'no-store',
    },
  });
}

async function write(request: Request, env: Env, key: string): Promise<Response> {
  const declared = Number(request.headers.get('Content-Length') ?? '0');
  if (declared > MAX_BODY_BYTES) return reply(413);
  const body = await request.arrayBuffer();
  if (body.byteLength > MAX_BODY_BYTES) return reply(413);

  // The two preconditions are what make this storage safe for more than one
  // device: "only if it is not there" claims a name, "only if unchanged"
  // protects a shared file. They are handed to the bucket, which checks and
  // writes as one step; checking here first would leave a gap between the two.
  const onlyIf = new Headers();
  const ifNoneMatch = request.headers.get('If-None-Match');
  const ifMatch = request.headers.get('If-Match');
  if (ifNoneMatch !== null) onlyIf.set('If-None-Match', ifNoneMatch);
  if (ifMatch !== null) onlyIf.set('If-Match', ifMatch);
  const conditional = ifNoneMatch !== null || ifMatch !== null;

  const stored = await env.BUCKET.put(key, body, conditional ? { onlyIf } : undefined);
  if (stored === null) return reply(412);
  return reply(201, { ETag: stored.httpEtag });
}

export async function handle(request: Request, env: Env): Promise<Response> {
  // An unset or throwaway password must never mean an open bucket.
  if ((env.WEBDAV_PASSWORD ?? '').length < MIN_PASSWORD_LENGTH) {
    return new Response('Set the WEBDAV_PASSWORD secret (12 characters or more).\n', {
      status: 503,
      headers: { 'Cache-Control': 'no-store' },
    });
  }
  if (request.method === 'OPTIONS') {
    return reply(204, { Allow: 'OPTIONS, GET, PUT, DELETE, MKCOL', DAV: '1' });
  }
  if (!(await authorised(request, env))) {
    return reply(401, { 'WWW-Authenticate': 'Basic realm="Typvia sync", charset="UTF-8"' });
  }
  const key = keyFor(new URL(request.url).pathname);
  if (key === null) return reply(400);

  switch (request.method) {
    case 'GET':
      return read(env, key);
    case 'PUT':
      return write(request, env, key);
    case 'DELETE':
      await env.BUCKET.delete(key);
      return reply(204);
    case 'MKCOL':
      // A bucket has no folders to make; a name is just the start of a key.
      return reply(201);
    default:
      return reply(405, { Allow: 'OPTIONS, GET, PUT, DELETE, MKCOL' });
  }
}
