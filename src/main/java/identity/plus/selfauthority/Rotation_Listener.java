/*
 * (C) Copyright 2016 Identity+ (https://identity.plus) and others.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * This code is part of the identity+ API Wrapper suite and it is meant to facilitate
 * access to the identity + ReST Service. While the ReST service is not dependent
 * upon this code, this code shortens implementation time because it wraps regular
 * ReST calls into a more developer friendly package.
 *
 * You are free to make changes to this code to better suite your particular
 * implementation and keep it closed source, however, if you consider the changes are relevant to the
 * the identity + community, please consider donating your changes back to the community.
 *
 * You are permitted to use the identity.plus package names in your fork as long as the
 * code can be used exclusively to connect to the Identity + ReST API services.
 *
 * Please submit bugs or improvement requests at https://identity.plus/
 *
 * Contributors:
 *     Stefan Harsan Farr
 */
package identity.plus.selfauthority;

import identity.plus.selfauthority.payloads.MTLS_ID;

/**
 * Receives a notification each time an ID is checked for rotation: when a new ID has been saved to its
 * wallet (and, for the agent ID, taken into use), and when no new ID was issued. Register it with
 * {@link identity.plus.Selfauthority#on_rotation(Rotation_Listener)}.
 *
 * Typical use: reload a component that reads the ID from disk on its own, such as a TLS terminator
 * or a sidecar serving the service ID. Listeners run on the thread that performed the rotation;
 * an exception thrown by a listener is logged and does not affect the rotation or other listeners.
 */
@FunctionalInterface
public interface Rotation_Listener {

    /**
     * Called after each rotation check.
     *
     * @param kind      which ID was checked, and whether it was rotated ({@code AGENT}, {@code SERVICE})
     *                  or not ({@code AGENT_NOOP}, {@code SERVICE_NOOP})
     * @param identity  for a rotation, the new ID: it contains secret material, do not log its fields.
     *                  For a no-op, the response without an ID: its {@link MTLS_ID#error()} says why
     *                  nothing was issued, and {@link MTLS_ID#issued()} is false
     */
    void rotated(Rotation_Event kind, MTLS_ID identity);
}