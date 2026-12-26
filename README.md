# Entra ID Guest Report

Generates an interactive, self-contained HTML cleanup report for every guest user (and external B2B member) in a Microsoft Entra ID tenant. Each account gets a **Remove / Review / Keep** recommendation with the reasons behind it. The report is designed for guest lifecycle reviews and access governance, and can run as a weekly automated report in Azure DevOps.

## Live demo

Try the report in your browser with fictional sample data (filters, sorting, detail modals and dark mode all work):

[![Entra ID Guest Report preview](docs/images/report-preview.png)](https://matejklemencic.github.io/EntraID-GuestReport/demo/)

**[▶ Open the live demo](https://matejklemencic.github.io/EntraID-GuestReport/demo/)**

## What it does

The script connects to Microsoft Graph, retrieves every guest account in the tenant and analyzes each one across several dimensions:

- **Invitation state**: accepted, pending (with the number of days since the invitation was sent), or no invitation state (cross-tenant sync, on-premises synced)
- **Sign-in activity**: last successful sign-in, last interactive and non-interactive sign-in attempts, days since last activity. This needs an Entra ID P1/P2 license; see [Sign-in activity](#sign-in-activity).
- **Access**:
  - **Groups**: direct memberships (nested groups are not followed), with group type (Microsoft 365, Security, Mail-enabled security, Distribution, dynamic) and a role-assignable flag
  - **Teams**: Microsoft 365 groups with a team provisioned, with visibility
  - **Applications**: app role assignments Microsoft Graph returns for the guest, including those granted to groups the guest is a direct member of (nested groups are not included), with the role name resolved and a **Via** column that shows whether the assignment is direct or comes from a group
  - **Directory roles**: Entra ID roles held directly by the guest, or through a role-assignable group the guest is a direct member of, including administrative-unit scope. Both **active** roles (permanent, or currently activated through PIM) and **eligible** roles (PIM, must be activated before use, with the eligibility end date) are shown
- **Sponsors**: the users or groups recorded as responsible for the guest
- **Identity provider**: Entra ID, Microsoft Account, Email one-time passcode, Google, Facebook, other federated IdPs, not redeemed, or On-Prem Synced for accounts synchronized from on-premises AD (they never redeem an invitation)
- **Guest domain**: the guest's home domain, read from the mail address or the `#EXT#` user principal name
- **User type**: B2B guests (`userType = Guest`) and external members (`userType = Member` with an `#EXT#` UPN or an external user state, e.g. from cross-tenant synchronization)
- **Account state**: enabled/disabled, on-premises synced, creation date (New Guest / Last Year / +1 Year buckets)
- **Cleanup recommendation**: Remove / Review / Keep. See [Cleanup recommendation](#cleanup-recommendation).

The output is a single `.html` file that works offline, with no external dependencies and no server required.

## Cleanup recommendation

Guest accounts don't carry permissions the way applications do, so the report doesn't compute a risk score. Instead, each account gets one actionable recommendation, built from the rules below and evaluated in order. Every rule that applies is listed in the recommendation modal, so the reasoning stays visible.

| Situation | Recommendation |
|-----------|----------------|
| Invitation pending for `-PendingInvitationDays` (default 30) days or more | **Remove** |
| Invitation pending for less than that | Keep |
| Created less than 30 days ago | Keep (grace period for new guests) |
| Sign-in activity unavailable (no P1/P2 license) | Review |
| No sign-in recorded, `-InactiveDays` (default 90) or more after redeeming the invitation / being created | **Remove** |
| No sign-in recorded, less than that | Review |
| No sign-in for `-RemoveAfterDays` (default 365) days or more | **Remove** |
| No sign-in for `-InactiveDays` days or more | Review |
| Signed in within `-InactiveDays` days | Keep |

After these rules, a few extra signals can adjust the result:

| Signal | Effect |
|--------|--------|
| Account disabled and inactive / no sign-in recorded | Review → **Remove** |
| Account disabled but recently active or new | Keep → Review |
| Holds or is eligible for one or more directory roles (directly or through a role-assignable group) | Keep → Review, and always listed as a reason |
| Synchronized from on-premises Active Directory | No change to the recommendation. The suggested action says the change must be made in on-premises AD, because changes in Entra ID are overwritten by the next sync |
| No sponsor, or no group/Teams/app/role access at all | Listed as information; doesn't change the recommendation |

The 30-day grace period for new guests and the 30-day limit for unredeemed invitations are this report's own defaults, not Microsoft guidance. Microsoft describes 90 to 180 days as a reasonable window for inactive accounts, and the 90-day review threshold follows that. For **Remove**: delete the account; deleted users can be restored from **Deleted users** within 30 days. For **Review**: confirm with the sponsor or resource owner, or use an Access Review.

### Sign-in activity

Activity is based on `signInActivity.lastSuccessfulSignInDateTime`. Entra ID only records successful sign-ins since December 2023. For accounts with no successful sign-in recorded, the report falls back to the most recent interactive or non-interactive sign-in **attempt**, which may have failed. Those dates are marked with `*` in the table and explained in the sign-in modal.

Reading `signInActivity` requires an **Entra ID P1 or P2** license and the `AuditLog.Read.All` permission. If the tenant can't return sign-in data, the script logs a warning and continues without it. The report then shows a banner, accounts that would be assessed on inactivity are marked **Review**, and invitation-based rules still apply.

## Report features

| Feature | Detail |
|---------|--------|
| Summary cards | Clickable cards for total guests, Remove, Review, Keep, pending invitations, no sign-in recorded, inactive, disabled, guests with active or eligible directory roles, and guests without a sponsor, each filtering the table |
| Search | Debounced real-time text search across name, UPN, mail, domain, company, sponsor, group, team, app and role names |
| Filter panel | Multi-dimensional filter tags for recommendation, last sign-in bucket, invitation state, enabled state, creation date bucket, user type, identity provider (including On-Prem Synced), access type and sponsor |
| Column sort | Click any sortable column header to sort ascending; click again to reverse |
| Export CSV | Downloads the currently visible (filtered) rows as a `.csv` file, UTF-8 with BOM for correct Excel rendering. The export includes extra columns not shown in the table: object ID, UPN, mail, company, days since last sign-in, group/team/app/role/sponsor names and the recommendation reasons |
| Copy for AI | Copies the report as text with an instruction for an AI assistant; see [Copy for AI](#copy-for-ai) |
| Export for deletion | Downloads the Object IDs of the visible (filtered) guests as a one-column file in the format of Entra admin center **Bulk delete**. On-premises synced guests and guests with directory roles or role-assignable group membership are left out, with a message. See [Bulk delete](#bulk-delete) |
| Dark / light mode | Toggle persisted to `localStorage`; a GitHub repo link icon sits next to the toggle in the header |
| Portal deep links | Guest names link to the user in the Entra portal; groups, Teams and apps in the modals link to their portal pages |
| Detail modals | Clickable badges open a detail panel; see [Interactive badges](#interactive-badges) |

## Copy for AI

**Copy for AI** copies the report as text, ready to paste into an AI assistant. The text has an instruction (write a prioritised remediation plan), an explanation of the report and its limits, and the data. The report itself sends nothing anywhere.

| Option | Data |
|---|---|
| Summary (default) | The whole report as numbers and types of findings. No names, no tenant ID |
| With details | The rows that match the current filters, with personal data of guests |

- Use an AI service that your organization has approved, especially for **With details**.
- The instruction tells the AI to start from the recommendations of the report and to mark its own ideas as "AI suggestion". Answers can still be wrong, so check them before you change anything.

## Interactive badges

Badges that only act as filters (User Type, Identity, Invitation, Enabled, New, No sponsor) add a filter when clicked. Modal tables are sortable: click any column header to sort ascending, click again to reverse.

| Column | Badge | Modal content |
|--------|-------|---------------|
| Last Sign-In | (date) | Last successful sign-in, last interactive and non-interactive attempts, created date, invitation state and change date, identity provider, creation type, company, UPN, mail and object ID |
| Access | Groups: N | Direct group memberships with type and role-assignable flag; each group links to the Entra portal |
| Access | Teams: N | Teams the guest is a member of, with visibility |
| Access | Apps: N | Applications with an app role assignment for the guest, with the assigned role, **Via** (Direct, or the group the assignment was made to) and assignment date |
| Access | Roles: N (M eligible) | Directory roles with type (Active or Eligible), assignment path (Direct or via group), scope and, for eligible roles, the eligibility end date; each role links to the Microsoft Learn built-in roles reference |
| Sponsors | N sponsor(s) | Sponsor name, UPN/mail and type (user or group) |
| Recommendation | Remove / Review / Keep | Suggested action, every reason that contributed, and the thresholds used |
| Guest | New | Plain filter badge for guests created in the last 30 days |

## Prerequisites

### PowerShell version

PowerShell 5.1 or PowerShell 7+.

### Microsoft Graph module

The script calls Microsoft Graph directly through `Invoke-MgGraphRequest`, so only the authentication module is required (version 2.0.0 or later):

```powershell
Install-Module -Name Microsoft.Graph.Authentication -MinimumVersion '2.0.0' -Scope CurrentUser -AllowClobber
```

The full `Microsoft.Graph` umbrella module works too.

### Entra ID permissions

The identity used to run the script (user, service principal, or managed identity) needs these **Microsoft Graph application permissions** with admin consent:

| Permission | Purpose |
|------------|---------|
| `User.Read.All` | Read guest and external member accounts and their sponsors |
| `AuditLog.Read.All` | Read sign-in activity (also requires an Entra ID P1/P2 license) |
| `Directory.Read.All` | Read group memberships, app role assignments and application roles |
| `RoleManagement.Read.Directory` | Read directory role assignments and eligible (PIM) role assignments |

For **interactive (user) runs**, these are requested as delegated scopes during sign-in. The signed-in user also needs a Microsoft Entra role for these calls, as listed in the Microsoft Graph documentation: Reports Reader (at least) for sign-in activity, and for the other calls a role such as Directory Readers (app role assignments, directory role assignments, sponsors), Global Reader or Guest Inviter (sponsors). Check the role requirements on each API page before using a least-privilege role.

### Eligible (PIM) roles

Eligible role assignments come from the PIM role eligibility schedules and are read with the same `RoleManagement.Read.Directory` permission. For interactive runs, Learn lists Global Reader, Security Reader, Security Operator, Security Administrator or Privileged Role Administrator as the roles that can read them. If the tenant doesn't have PIM available, or the account can't read eligibility, the script logs a warning and continues. The report then shows a banner and the Roles modal says that only active roles are listed, so a guest that is merely *eligible* for a role is not flagged in that run.
## Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-IncludeAccessDetails` | Switch | Off | Also collect group, Teams, application and sponsor details. Skipped by default for speed; directory roles (active and eligible) are always reported. Without it, the Access and Sponsors columns show a "Not collected" badge. Slower on very large tenants. |
| `-TenantId` | String | None | Entra ID tenant ID. Required for Service Principal authentication. |
| `-OutputPath` | String | Auto-generated | Path for the HTML report. Defaults to `EntraIDGuestReport_{TenantName}_{Date}.html` in the current directory. |
| `-TargetUser` | String | None | Analyze a single guest or external member by object ID or user principal name. Skips tenant enumeration and the confirmation prompt. |
| `-InactiveDays` | Int | `90` | Days without a sign-in after which a guest is marked for Review. |
| `-RemoveAfterDays` | Int | `365` | Days without a sign-in after which a guest is marked for Remove. Must be greater than `-InactiveDays`. |
| `-PendingInvitationDays` | Int | `30` | Days after which an unredeemed invitation is marked for Remove. |
| `-ExcludeExternalMembers` | Switch | None | Only report `userType = Guest` accounts; skip external members. |
| `-DryRun` | Switch | None | Run the full analysis but skip writing the report to disk and opening the browser. |
| `-NonInteractive` | Switch | None | Suppress all prompts and skip automatic browser launch. Required for unattended or pipeline runs. |
| `-UseManagedIdentity` | Switch | None | Authenticate using the Managed Identity of the hosting environment. System-assigned by default; add `-ClientId` for a user-assigned identity. |
| `-ClientId` | String | None | App (client) ID for Service Principal authentication. Must be combined with `-CertificateThumbprint` and `-TenantId`, or with `-UseManagedIdentity` to select a user-assigned Managed Identity. |
| `-CertificateThumbprint` | String | None | Certificate thumbprint for Service Principal authentication. Requires `-ClientId`. |
| `-AccessToken` | SecureString | None | Pre-acquired Microsoft Graph token. Used in Azure DevOps pipelines via `Get-AzAccessToken`. |

## Manual usage

### Interactive sign-in (default tenant)

```powershell
.\Get-EntraIDGuestReport.ps1
```

A browser window opens for Microsoft sign-in. The report is saved to the current directory and opened automatically when complete.

### Interactive sign-in for a specific tenant

```powershell
.\Get-EntraIDGuestReport.ps1 -TenantId "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
```

### Service Principal with certificate

```powershell
.\Get-EntraIDGuestReport.ps1 `
    -TenantId "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" `
    -ClientId "yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy" `
    -CertificateThumbprint "ABCDEF1234567890ABCDEF1234567890ABCDEF12" `
    -NonInteractive `
    -OutputPath "C:\Reports\GuestReport.html"
```

### Managed Identity

```powershell
# System-assigned Managed Identity
.\Get-EntraIDGuestReport.ps1 -UseManagedIdentity -NonInteractive -OutputPath ".\report.html"

# User-assigned Managed Identity (select by its client ID)
.\Get-EntraIDGuestReport.ps1 -UseManagedIdentity -ClientId "yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy" -NonInteractive -OutputPath ".\report.html"
```

### Custom thresholds

```powershell
# Review after 60 days without sign-in, remove after 180 days, expire invitations after 14 days
.\Get-EntraIDGuestReport.ps1 -InactiveDays 60 -RemoveAfterDays 180 -PendingInvitationDays 14
```

### Analyze a single guest

```powershell
.\Get-EntraIDGuestReport.ps1 -TargetUser "john_contoso.com#EXT#@fabrikam.onmicrosoft.com"
```

### Large tenants

By default the script skips group, Teams, application and sponsor details, so a run only covers activity, invitation state and directory roles. Add `-IncludeAccessDetails` to collect the rest. Those details are read through Microsoft Graph JSON batching (20 requests per call, three requests per guest), so on tenants with tens of thousands of guests expect a much longer run.

### Include group, Teams, application and sponsor details

```powershell
.\Get-EntraIDGuestReport.ps1 -IncludeAccessDetails
```

## Bulk delete

The report never deletes anything. It prepares the list, and you delete with the tool built into Entra.

1. In the report, filter to the guests you want to remove (for example **Recommendation = Remove**), and review the list.
2. Click **Export for deletion**. The file `EntraIDGuestDeletionList_YYYY-MM-DD.csv` contains only the Object IDs of the visible guests, under the header Entra expects:
   ```
   UserPrincipalName or Object ID [UPN or objectId] Required
   ```
3. In the Microsoft Entra admin center go to **Users > All users > Bulk operations > Bulk delete** (User Administrator or higher), upload the file and wait for the validation before you submit.

What the button does for safety:

- If no filter is active, it warns that **all** guests would be exported.
- **On-premises synced guests are left out.** Delete them in on-premises Active Directory; if you delete only the Entra ID object and the account still exists on-premises, the sync may restore it.
- **Guests with active or eligible directory roles, or in a role-assignable group, are left out.** Deleting them takes Privileged Authentication Administrator or Global Administrator, so handle them deliberately.
- The dialog tells you how many guests are exported and how many were left out.

Good to know (Microsoft Learn):

- The file has to match the portal's CSV template. If Microsoft changes the header, download the template from the **Bulk delete** page, compare the header, and update `$deletionCsvHeader` at the top of the script. The portal validates the file before anything is deleted, so a mismatch is caught early.
- Failed rows are listed in the results file on the **Bulk operation results** page.
- Large files may not finish within the hour. Split them into smaller batches.
- Deleted users can be restored from **Deleted users** for 30 days.

### Alternative: PowerShell

The same file works with PowerShell. Preview first with `-WhatIf`; remove it to delete.

```powershell
$column = 'UserPrincipalName or Object ID [UPN or objectId] Required'
Connect-MgGraph -Scopes User.DeleteRestore.All
Import-Csv .\EntraIDGuestDeletionList_YYYY-MM-DD.csv | ForEach-Object { Remove-MgUser -UserId $_.$column -WhatIf }
```

Microsoft Learn names `User.DeleteRestore.All` as the least-privileged permission on the `Remove-MgUser` page, but the Graph API page lists `User.ReadWrite.All`. If the first is rejected in your tenant, use the second.
## Azure DevOps pipeline

The included `azure-pipelines.yml` automates weekly report generation using a federated Azure service connection. No secrets or passwords are stored in ADO.

### How it works

1. The pipeline runs on a schedule (every Monday at 06:00 UTC) and on every push to `main`.
2. The `Microsoft.Graph.Authentication` module is restored from a pipeline cache (`Cache@2`). On the first run it is downloaded once with `Save-PSResource` and saved back to the cache.
3. The `AzurePowerShell@5` task authenticates using the ADO service connection (`azureSubscription`), which uses **Workload Identity Federation**. The task retries once on transient failures.
4. The task obtains a Graph access token from the authenticated Az context and passes it to the script via `-AccessToken`.
5. The HTML report is saved to `$(Build.ArtifactStagingDirectory)` and published as a pipeline artifact named `EntraIDGuestReport`.
6. The run gets a **markdown summary tab** with the recommendation and signal counts. If any guest holds or is eligible for an Entra ID directory role, the script logs a pipeline warning and the run completes as **SucceededWithIssues** (orange). These signals are emitted only when the script detects an ADO agent via `TF_BUILD`; local runs are unaffected.

> **Token lifetime:** the Graph token obtained via the service connection is valid for roughly an hour and can't be refreshed mid-run. Directory role assignments are pre-fetched in bulk and per-guest details use JSON batching to stay well within that window. Access details (groups, Teams, applications, sponsors) are off by default; on very large tenants, think twice before adding `-IncludeAccessDetails` to the script call in the pipeline.

> **Personal data:** the report contains names and email addresses of external users. Set an artifact retention period that matches your data protection requirements.

### Import the repository into Azure DevOps

1. In your ADO project: **Repos → Files**, then click **Import** (on a brand-new empty repo you'll see an **Import a repository** button instead).
2. **Clone URL**: `https://github.com/matejklemencic/EntraID-GuestReport`. Leave **Requires authorization** unchecked; this repo is public.
3. Click **Import**.

### Setup steps

**1. Create an Azure service connection in ADO**

**Project Settings → Service Connections → New service connection → Azure Resource Manager**. Select **Workload Identity Federation** with **automatic** app registration, and pick the subscription to scope the connection to.

**2. Grant the service principal Graph permissions**

Find the service principal created for your service connection in Entra ID (**App registrations**) and add these **Application permissions** with admin consent:

- `User.Read.All`
- `AuditLog.Read.All`
- `Directory.Read.All`
- `RoleManagement.Read.Directory`

**3. Update the pipeline file**

Edit `azure-pipelines.yml`, set `azureSubscription` to the name of your service connection, then commit and push the change to `main`:

```yaml
azureSubscription: "Your-Service-Connection-Name"
```

**4. Create the pipeline in ADO**

**Pipelines → New pipeline → Azure Repos Git → select the repo → Existing Azure Pipelines YAML file → `/azure-pipelines.yml`** → **Save** (or **Save and run**).

**5. Run or schedule**

Push to `main` to trigger immediately, or let the Monday schedule run automatically. The report is available under the pipeline run's **Artifacts** tab.

> **First-run authorization:** if the service connection wasn't granted access to all pipelines, the first run pauses with a **"This pipeline needs permission to access a resource"** banner. Open the run and click **Permit**.

> **Hosted agent parallelism:** new ADO organizations often start with 0 free hosted parallel jobs, so the run queues indefinitely. Link an Azure subscription for billing under **Organization Settings → Billing** to get the free tier, or use the [request form](https://aka.ms/azpipelines-parallelism-request).

### Pipeline output

The artifact `EntraIDGuestReport` contains:

```
EntraIDGuestReport_YYYY-MM-DD.html
```

Download the artifact from the pipeline run and open the HTML file in any browser. No internet connection is required.

## File reference

| File | Purpose |
|------|---------|
| `Get-EntraIDGuestReport.ps1` | Main script |
| `azure-pipelines.yml` | Azure DevOps pipeline definition |
| `docs/demo/index.html` | Sample report with fictional data, published as the live demo through GitHub Pages |
| `docs/images/report-preview.png` | Screenshot used in the live demo section |

## Author

[Matej Klemencic](https://www.matej.guru)
