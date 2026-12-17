<h1 align="center">
	<img src="https://github.com/user-attachments/assets/93bc69a7-82b3-44b3-a577-52d6b56edc51" width="15%" /> <br>
	Happwner
</h1>

<h3 align="center">
Forced to use Happ? Let's fix that.
</h3>

<p align="center">
An Android app for exporting subscriptions from the proprietary proxy utilities into any VPN clients.
</p>

<p align="center">
  <b>English</b> |
  <a href="README_RU.md">Русский</a>
</p>

<p>
<details align="center">
<summary>Screenshots</summary>
<div>
<img src="https://github.com/user-attachments/assets/a025a553-1da5-4fad-9e73-a25ef8297c79" width="30%" />
<img src="https://github.com/user-attachments/assets/750fba76-7e87-478d-b047-60ef2940ce0b" width="30%" />
<img src="https://github.com/user-attachments/assets/bf9551c0-78c1-4be8-b992-2208a1c8c004" width="30%" />
<img src="https://github.com/user-attachments/assets/728c1d22-d652-483d-a931-9cfe96663920" width="30%" />
<img src="https://github.com/user-attachments/assets/eecf7803-5c85-4b91-8b05-12bd2da3bc7d" width="30%" />
<img src="https://github.com/user-attachments/assets/0bfeb870-087b-40d7-a46f-37c8e87afb6d" width="30%" />
<img src="https://github.com/user-attachments/assets/14f41fc2-65d6-42b5-91ae-0b2942a09925" width="90%" />
<img src="https://github.com/user-attachments/assets/4947df25-3ace-4138-b9d0-83d9b3e09196" width="90%" />
<img src="https://github.com/user-attachments/assets/78cac70e-d967-435e-9ab7-047fe8ff8b1f" width="30%" />
<img src="https://github.com/user-attachments/assets/50e868aa-a510-41de-904c-8cb6bf99f16c" width="30%" />
<img src="https://github.com/user-attachments/assets/cac1bc89-cca2-48f8-9973-f31bbd8cace2" width="30%" />
</div>
</details>
</div>
</p>

## Quick start

1. Install the APK from [Releases](https://github.com/Omegaplexx/Happwner/releases) — **Android 5.0+** is supported
2. Paste a `crypt` link into the URL field and tap the key icon
3. Generate an HWID, pick one of the built-in User-Agents and tap *Profiles*

The app will show configurations ready to be moved into your VPN client

## Features

* **Link decryption**. Supported formats:
  * Happ: `crypt5` (salted/legacy), `crypt4`, `crypt3`, `crypt2`, `crypt`
  * v2RayTun: `crypt3`, `crypt4`, `key3`
  * INCY: `crypt1`

* **Subscription decryption**. If a provider encrypted their profiles with `key[01-90]` key built into Happ, the app will automatically decrypt them
* **HWID spoofing**. Allows bypassing device limits and restoring access to subscriptions after changing devices
* **Profile conversion** for compatibility with VPN clients. See the [section below](#profile-conversion)
* **Subscription Bridge** — a server for updating Happ subscriptions inside any apps (NekoBox, Hiddify, v2rayNG, and others), supports local network
* **Handling intent links** `happ://add` and its v2RayTun and INCY counterparts, so that subscription links go from the browser straight into Happwner

## Profile conversion

Happ providers serve profiles as Xray JSON, which not every client supports. Happwner can "translate" those configs into one of three formats:
1. sing-box JSON
2. Mihomo YAML
3. URI deeplinks

The mode is chosen separately for two cases:
* **Profiles** — for requesting profiles inside Happwner itself
* **Subscription** — when another app requests them through the Bridge

Some Xray features have no equivalents in other formats, so not every profile can be converted. Unsupported profiles are skipped. Learn more in [conversion_limitations.md](conversion_limitations.md).

## Extras

An alternative ways to get the original subscription URLs. All of them require additional steps on your part and do not guarantee a result.

### [Happanion](https://github.com/Omegaplexx/Happanion)

Some VPN providers send subscriptions from the browser or bot directly to the forced app, making it impossible to pass the link to Happwner via the system *Open With* dialog. Happanion installs **instead of** the forced app and redirects the subscription URL to Happwner.

### Xposed

Used mainly to intercept links. Features:

* **Link interception**. An alternative way to decrypt subscription links if Happwner doesn't support it natively
* **HWID spoofing** inside target apps
* **Access to encrypted subscriptions' profiles**. Happ and v2RayTun only. Forces profile parameters to be shown and allows exporting configs even when the subscription is encrypted
* **Quick Happwner access** via a three-finger tap while a target app is open

#### Installation

##### Root

1. Install Happwner and the target app
2. Enable Happwner in your Xposed manager and select the scope
3. Restart Happwner and the selected apps

##### No Root

1. Install Happwner and the target app
2. In Happwner: *Settings → Xposed → Patcher → Your target → Patch*. Patching is performed using [LSPortable](https://github.com/Omegaplexx/LSPortable).

## Why Happwner?

To give users control over their subscriptions again, improve service transparency, and protect them from dishonest resellers. You should always know who you're trusting with your traffic and which servers it passes through.

**Happ is not just a VPN app**, it's part of a commercial ecosystem built for VPN providers. It gives them extended capabilities by introducing restrictions for users.

* Encrypted links (`happ://crypt5`) force you to install Happ, hide the real subscription URL, and block you from seeing server addresses
* The hardware identifier (HWID) tightly binds a purchased subscription to a specific device
* The lack of advanced settings in Happ makes it impossible to hide traffic from questionable providers using proxy chains
* If a [Provider ID](https://www.happ.su/main/ru/dev-docs/provider-id) is embedded into a `crypt5` link, the app will once a day compare the subscription domain hash, app version, and OS version against the data specified in the seller's dashboard on [happ-proxy.com](https://happ-proxy.com)
* A seller who added a **Provider ID** to an encrypted link gains the ability to [remotely manage the application](https://www.happ.su/main/ru/dev-docs/app-management) without user interaction — force HWID transmission, substitute the subscription URL, disable proxy authentication, and so on:

<details>
<summary>Provider ID capabilities</summary>

* Force-enable HWID transmission even if it is disabled in settings
* Block manual User-Agent changing while still allowing remote changes
* Manage local SOCKS and HTTP proxies by reconfiguring or **disabling authentication**
* Force users to connect to a specific server when launching Happ
* Disable global routing in Happ
* Configure application proxying by adding or removing exclusions
* Hide VPN servers depending on the connection type (Wi-Fi / mobile network)
* Configure automatic server testing (auto-ping) when opening the app
* Control the `ping` type (`via Proxy - GET/HEAD`, `TCP`, `ICMP`) and specify a custom URL for server availability checks
* Change the subscription URL
* Set the subscription auto-update interval
* Enable Happ auto-start on device boot
* Force-update all subscriptions every time the app starts
* Expand the server list after subscription updates or completely disable collapsing
* Pin or unpin subscriptions in the main list
* Change server sorting order alphabetically or by ping
* Control traffic multiplexing

**The list is incomplete.** Management parameters are sent through HTTP headers and the response body with each subscription update.
</details>

## Acknowledgements

* **[slavrom21](https://github.com/21slavrom)** for his invaluable contribution to the project (and most of the hard work): reverse-engineering Happ, refactoring the converters, new animations, Monet support, and many other improvements.

## Terms of Use

You may use, copy, distribute, modify, and build this software for non-commercial purposes, provided that proper attribution is given to the authors (**Omegaplex**, **slavrom21**) and a link to the source repository is included (https://github.com/Omegaplexx/Happwner)

Commercial use, sale, monetization, inclusion in commercial products, or generating profit from this software without the author's permission is prohibited.

## Disclaimer

I assume no obligations toward users, do not guarantee the software will function correctly, and am not responsible for any actions you take.

Happ attempts to prevent VPN server reselling by restricting user actions. I remove those restrictions and restore the ability to use servers for purposes beyond the provider's intended limitations. **I condemn any activity that harms a VPN provider's infrastructure and encourage using Happwner responsibly**: the program is intended for personal convenience.