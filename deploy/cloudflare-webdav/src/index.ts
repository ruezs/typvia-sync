// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0

// The entry module may export handlers and nothing else; the logic and the
// names its tests need live beside it.
import { handle, type Env } from './handler';

export default {
  fetch: (request: Request, env: Env): Promise<Response> => handle(request, env),
};
