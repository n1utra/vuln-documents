# osTicket Stored XSS via Inbound Email Collaborator Display Name

## Summary

In osTicket v1.18.5, inbound email recipient handling sanitizes a double-encoded HTML display name and then applies a second `htmldecode()`, so malicious HTML tags bypass sanitization and are written to `ost_user.name`. When the user is automatically added to an organization based on the email domain, opening the organization edit page as a staff member causes `org-profile.tmpl.php` to output that name unescaped inside the member drop-down, executing arbitrary JavaScript in the staff/admin browser session (for example, an `alert(document.domain)` pop-up).

Provided the target organization has an email domain mapping configured, an unauthenticated attacker can send a crafted email to the help desk and, when a staff member opens the organization edit page, steal the CSRF token and then create administrator accounts or change system configuration as the current staff member.

## Details

- Affected version: osTicket v1.18.5 (commit `c0cb19a46003b4891ee56e54bb01b0ae83a2938d`)
- Vulnerable components:
  - `include/class.mailparse.php` `EmailDataParser::getHeaderInfo()`: extracts the display name `$addr->personal` from To/Cc recipients without any HTML filtering and places it directly into `$info['recipients'][]['name']`
  - `include/class.ticket.php` `Ticket::postMessage()`: iterates over `$vars['recipients']` and calls `User::fromVars($recipient)` for every recipient that is not a delivered-to address
  - `include/class.user.php` `User::fromVars()`: line 235 uses `trim(Format::htmldecode(Format::sanitize($name, false)))`, i.e. it calls `Format::htmldecode()` again *after* `Format::sanitize()`
  - `include/class.format.php` `Format::safe_html()`: defaults to `decode => true` and performs one `htmldecode()` before sanitization; double-encoded HTML is only turned into entity text on this first pass, so sanitization does not remove the tags, and the second (outer) decode restores executable HTML
  - `include/class.user.php` lines 243-247: calls `Organization::forDomain($domain)` based on the email domain, automatically adding the new user to the organization (`include/class.organization.php` lines 267-278)
  - `include/ajax.orgs.php` `OrgsAjaxAPI::editOrg()` (lines 73-91): only checks `Organization::PERM_EDIT` before including `templates/org-profile.tmpl.php`
  - `include/staff/templates/org-profile.tmpl.php` lines 95-99: inside `foreach ($org->allMembers() as $u)` it directly calls `echo $u->getName();` without `Format::htmlchars()`

Attack chain: crafted email `To` display name → `EmailDataParser::getHeaderInfo()` keeps the original double-encoded string → `Ticket::postMessage()` calls `User::fromVars()` → the raw HTML name is stored and the user is automatically added to the organization by domain → a staff member requests `/scp/ajax.php/orgs/{id}/edit` → `org-profile.tmpl.php` outputs the unescaped name → JavaScript executes in the staff session.

Preconditions:
- The target organization exists and has a domain mapping configured (e.g. `evil.test`)
- The attacker can deliver email to the help desk; that address is the system default incoming email (needed to set `to-email-id`)
- The staff member has the `Organization::PERM_EDIT` permission and opens the organization edit page (by clicking the organization name on the Users page, or by directly visiting `/scp/ajax.php/orgs/{id}/edit`)

## Proof of Concept

Test environment: Ubuntu 24.04 + nginx + PHP 8.4.28 + MariaDB 10.11.14, osTicket v1.18.5 deployed at `http://192.168.127.134:8088`.

Setup:
- Organization `Evil Corp` created (id=2, domain=`evil.test`)
- API key `OSTESTKEY0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ` configured, with `ost_api_key.ipaddr` set to `192.168.127.1` (matching the request source IP)
- `support@example.com` is the system default incoming email address

Step 1: Deliver an email with a double-encoded display name through the email API:

```http
POST /api/http.php/tickets.email HTTP/1.1
Host: 192.168.127.134:8088
X-API-Key: OSTESTKEY0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ
Content-Type: message/rfc822
Content-Length: 375

From: Reporter1 <reporter1@other.test>
To: "&amp;lt;/option&amp;gt;&amp;lt;/select&amp;gt;&amp;lt;img src=x onerror=alert(document.domain)&amp;gt;" <collab01@evil.test>, support@example.com
Subject: R1 alert repro
Message-ID: <r1-alert-final@other.test>
Date: Wed, 30 Dec 2026 11:20:00 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8

hello r1 alert
```

Expected result: `201 Created` with ticket number `422386`; a new row is added to `ost_user` with `id=14`, `name=</option></select><img src=x onerror=alert(document.domain)>` and `org_id=2`.

Step 2: A logged-in staff member requests the organization edit endpoint (`OSTSESSID` is the current staff session cookie):

```http
GET /scp/ajax.php/orgs/2/edit HTTP/1.1
Host: 192.168.127.134:8088
Cookie: OSTSESSID=<logged-in staff session cookie>
Accept: */*
```

The response contains the member name unescaped:

```html
<option value="14" ></option></select><img src=x onerror=alert(document.domain)></option>
```

Step 3: After logging into the SCP in a browser, open the Users page and click the organization name `Evil Corp` (equivalent to directly requesting the organization edit endpoint above). When the edit dialog loads, the image fails to load and fires `onerror`; the browser displays an `alert` dialog containing `document.domain` (`192.168.127.134`), proving that JavaScript executed in the staff session.

## Impact

- An unauthenticated attacker can store persistent malicious data through an inbound email and execute arbitrary JavaScript in the browser of any staff member or administrator who opens the organization edit page
- The attacker can read the CSRF token in the page (`meta[name=csrf_token]`) and call backend endpoints as the current staff member, for example to create a new administrator account, change system configuration, or read/export ticket data
- This issue shares its root cause with CVE-2026-144337: v1.18.5 only fixed the collaborator name output in `ticket-preview.tmpl.php` and `task-preview.tmpl.php`, while `org-profile.tmpl.php` still has an unescaped output point
- Recommended fix: output the name with `Format::htmlchars($u->getName())` in `org-profile.tmpl.php`; also remove the second `htmldecode()` after sanitization in `User::fromVars()`, or run HTML sanitization after the final decode
