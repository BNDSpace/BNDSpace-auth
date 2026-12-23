# Accounts and access

An account has an **identity** (`student` or `staff`) and a **role** (`user`,
`admin`, or `dev`). Identity determines which profile supplies the person's
details. The role controls what they can do in BNDSpace Auth. Connected
applications assign their own roles.

## Register a student or invite a staff member

Student self-registration starts open. A developer can pause or reopen it in
[Settings](http://localhost:8787/admin/settings).

- **Students** enter the eight-digit ID and full name of an unlinked, currently
  enrolled student in the [school roster](roster.md). The service checks the
  match before sending an email code and again when linking the account.
- **Staff** register through [Invitations](http://localhost:8787/admin/invites).
  Enter the recipient's full name and email, choose a role, and send the link.
  It expires after 24 hours. An admin can invite a staff member as a `user`.
  A developer can also grant `admin` or `dev`.

Users must confirm they are at least 14 and accept the current privacy policy
and terms of use. To sign in to a connected app, they need an active account
and, for students, a linked roster record. Alumni keep their existing links.

## Sign-in rules

Users can sign in with their username or verified email address. Both lookups
ignore case. Email verification is separate from choosing a username.

| Field or event | Rule |
| --- | --- |
| Username | 3–32 Han characters, ASCII letters, digits, hyphens, or underscores. Eight-digit numbers and the names `root`, `admin`, `dev`, `system`, and `bndspace` are reserved. |
| Password | 8–128 characters. The service stores an Argon2id hash. |
| Failed sign-ins | 10 failures in a 60-minute window lock the account for one hour. A successful sign-in clears the failure count. |
| Email code | Expires after 15 minutes or five incorrect attempts. Wait 60 seconds between requests. Each address can receive at most 12 codes in 24 hours. |

## Sessions and recovery

[My account](http://localhost:8787/account) lists active sessions and connected
apps. The service keeps the 10 most recent sessions per account. Sessions last
seven days by default. To change this, set `SESSION_TTL` to a Go duration of at
least one minute, such as `24h`.

| Action | Effect |
| --- | --- |
| Sign out | Ends the session on this device. |
| Sign out of all devices | Ends all sessions and revokes tokens. |
| Change password in My account | Keeps the current session, signs out other devices, and revokes tokens. |
| Reset a forgotten password | Ends all sessions and revokes tokens. |
| Revoke an app's access | Removes that app's grant and queues revocation in Hydra. |

## Manage accounts

In [Accounts](http://localhost:8787/admin/accounts), search by username, full
name, email, student ID, or subject (`sub`). Select the action and confirm it.
You cannot manage your own account through the administration page.

- An `admin` can manage accounts with the `user` role. Only staff can hold `admin`.
- A `dev` can also manage other administrators and developers, change roles,
  configure applications, and control student registration. A student with a
  verified roster link can hold `dev` and retain it after leaving school.
- If a student ID is linked to the wrong account, verify the error with the
  school before unlinking it. The student can then link the correct record in
  **My account**.
- If someone registered as another student, [reassign the record](#reassign-a-student-record)
  instead. After a plain unlink, the same person could claim it again.
- Account deletion is permanent. Registering again creates a new `sub`. See
  [profile retention](roster.md#how-accounts-link-to-profiles) for what remains.

Keep at least one active developer. Follow the [handover procedure](operations.md#transfer-developer-access)
when responsibility changes.

## Reassign a student record

A name and student ID show that a person is on the roster, not who they are.
Anyone who knows both can register first. When the real student reports this:

1. Check their school card.
2. Find the record in [Student roster](http://localhost:8787/admin/roster) and
   open **Reassign**.
3. Enter the student's own email address, confirm, and send the invitation. The
   address must not belong to an existing account.

The previous account loses the record, its role, its sessions, and all app
access. For 24 hours only the invited student can claim the record. If the link
expires or you cancel it in **Invitations**, the record is open again. Reassign
it again to send a new link. Connected apps must remove the student ID they
copied for the previous account.

Ten wrong name and ID combinations in an hour pause further attempts for that
ID and for that name. Invitations still work during the pause.

## Find an audit event

The [Audit log](http://localhost:8787/admin/audit) records the actor, target,
action, time, result, and changed fields. Neither the web interface nor the
operator CLI asks for a reason. CLI events include the process UID and the
operator ID entered at the prompt.

Search for an exact actor, target, or action. For an account, paste the complete
short reference shown on the page, including its leading `#`, or use the original
UUID. For example, search for `roster.import` to check whether an import committed.

Accounts, Student roster, and Audit log show up to 100 entries per page and
preserve filters when you select **Next page**.
