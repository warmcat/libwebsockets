# lws-oauth-preauth

This plugin provides a WebSocket-based waiting room for devices that have not yet been paired/authorized via RFC 8628 (OAuth 2.0 Device Authorization Grant). It acts as an intermediary signaling channel where pre-authenticated admin clients can securely identify and interact with unauthenticated devices before full pairing.

## Features

- Maintains a list of connected unauthenticated "devices" and authorized "listeners" (admins).
- Validates authorized admin listeners via JWT (JSON Web Tokens) provided via an HTTP cookie.
- Allows admins to discover unauthenticated devices currently waiting for pairing.
- Facilitates sending "identify" commands to specific devices, often used to trigger a physical indication (like a blinking LED) so the admin can verify physical possession of the device before authorizing it.

## Configuration PVOs (Per-VHost Options)

| Name | Meaning | Default |
|---|---|---|
| `cookie-name` | The name of the HTTP cookie that carries the JWT for admin validation. | `auth_session` |
| `jwt-jwk` | The JSON Web Key (JWK) string used to verify the JWT signature. Can be the literal JSON or a path to a file depending on LWS configuration. | N/A |
| `auth-api-url` | The absolute base URL of the auth server, whose `lws-auth-feed` this subscribes to.  Needed with `auth-feed-secret`. | N/A |
| `auth-feed-secret` | The secret to subscribe to the auth server's feed with, the same as the auth server's `feed-secret`: 32 to 128 printable characters, or, if it starts with `/`, the path of a file holding them.  With it, listeners may be on a registered app's page, where `lws-login`'s widget runs, and a listener goes when its session is revoked.  Without it, only the auth server's own pages may listen, and revocations are not seen. | N/A |
| `auth-feed-fail-closed` | As `lws-login`'s: if `1`, nobody may listen while the feed's last snapshot is older than `auth-feed-grace-secs`.  Without a current snapshot, nobody may listen anyway, since there is no way to tell a session is not revoked. | `0` |
| `auth-feed-grace-secs` | As `lws-login`'s. | `300` |
| `max-devices` | Maximum number of unauthenticated devices pending simultaneously, bounding what they can hold open. When the room is full, a new device displaces the oldest device that has never announced a `serial`.  If every device has, it displaces the oldest device of the peer holding the most of the room, if that peer holds more than the newcomer's does, so a few peers cannot hold the room against everyone else; only when the room is shared evenly is the newcomer refused. `0` disables the cap. | `32` |
| `max-devices-per-peer` | Maximum pending devices from one peer. A peer is a host: an IPv4 address, or an IPv6 /64, since one IPv6 host commands all the addresses of its /64. A peer at its cap displaces its own oldest device (a silent one first), so a peer at its cap only ever evicts itself. `0` disables the cap. Raise it where many devices pair at once from behind one NAT. | `8` |

## Operation

- **Devices**: Devices connect to this protocol over WebSocket and send JSON payloads containing their identifying information (`name`, `serial`, `user_code`).
- **Listeners (Admins)**: Admins connect to the same protocol, providing their JWT cookie.  A listener is shown every waiting device's `user_code`, so it must be a live session with the `admin` grant, from a page that may listen: the `Origin` must be the auth server's own, or, with the auth feed, the origin of an app's registered `redirect_uri`.  With the feed, the session's epoch must also be the one the feed has, and a listener goes when a new snapshot revokes its session.  A connection that fails any of this is not a listener, and is told nothing.
- **Broadcast**: When a device announces itself or disconnects, the plugin tells all connected listeners, `{"event":"device_joined","id":<id>,"name","serial","user_code","expires"}` and `{"event":"device_left","id":<id>,"serial"}`.  A listener that connects later is told about every device already announced.
- **Identification**: A listener can send `{"cmd": "identify", "id": <id>}`. The plugin will route this `identify` command down to the device with that id, allowing it to perform a physical identification action (e.g., blink an LED).

The `id` is the plugin's, one per device connection.  The `name` and `serial` are only what the device says about itself: any client can connect and announce any serial, including one a real device already announced.  So listeners must know devices by `id`, not `serial`: then the device that blinks for an identify is the one whose `user_code` the admin is looking at.  A device announces once; later announcements on the same connection are ignored, so it can't change what it showed after it was identified.
