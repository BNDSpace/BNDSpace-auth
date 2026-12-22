# Student roster

Use [Student roster](http://localhost:8787/admin/roster) to add or edit one
student, or to import a complete list of enrolled students.

**Every upload covers the entire school.** The import proposes changing missing
students to `alumni` and keeping their last recorded details. For a correction
to one student or class, edit the affected records individually. Search filters
and pagination have no effect on the import.

## Prepare the workbook

Use one worksheet in an `.xls` or `.xlsx` file of at most 10 MiB, with up to
50,000 data rows. Include each of these columns once in the first row.

| Header | Also accepted | Value |
| --- | --- | --- |
| `student_id` | `学号` | A unique eight-digit ID. Format the column as text to keep leading zeros. |
| `name` | `姓名` | The student's full name as it should appear at registration. |
| `grade_label` | `年级` | Use a label from the **Grade label** suggestions under **Add student**. The [importer](../internal/roster/parse.go) derives grade and division from it. |

Only use this sample with an empty development database. Keep the grade labels
in their original language even when you use English column headers.

| student_id | name | grade_label |
| --- | --- | --- |
| `00000001` | Alex Chen | 北校区初二 |
| `00000002` | Sam Lin | 国际部高一Grade10 |

## Review and confirm

1. Open **Import school roster**, choose the workbook, confirm the action, and
   select **Review changes**.
2. Check the proposed additions, changes, returning students, and students
   leaving the school. Review linked accounts and developer roles. The totals
   reflect the proposal before you resolve conflicts.
3. For each conflict with a manual edit, choose **Keep manual edit** or
   **Use imported record**. Keeping a manual edit preserves the existing row.
4. Select **Confirm full import** to apply the changes or **Cancel import** to
   discard the preview. Only the uploader can do either.

At confirmation, the service rechecks revisions, profile data, account links,
and roles against the full roster. It saves the import, individual decisions,
profile updates, and audit events in one transaction. Roster changes leave
account status and roles intact.

## Recover from an interrupted import

The server holds each [preview](../internal/roster/preview.go) in memory for
15 minutes. A preview can commit only once.

| What happened | What to do |
| --- | --- |
| A conflict has no decision, or the database confirmed a rollback | Retry the same preview before its original expiry time. |
| The preview expired, the process restarted, or a relevant record changed | Upload the workbook again and review the new comparison. |
| You lost the response and cannot tell whether the import committed | Check the [audit log](accounts.md#find-an-audit-event) for `roster.import` and verify the affected records before retrying. |

## How accounts link to profiles

The `student_profiles` table holds one row per permanent student ID, including
students without accounts. An unlinked row has a null `account_id`. To link it,
the ID and name must match a `current` student. Unlinking a mistaken association
or deleting the account clears the link and preserves the school record.

Staff members get a `staff_profiles` row when they accept an invitation. Deleting
a staff account removes that profile. **My account**, account search, and
[UserInfo](oidc.md#userinfo-claims) read the full name from the corresponding
profile.
