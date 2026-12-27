# BRAHMASTRA Firestore Security Specification

## 1. Data Invariants
1. **Strict Tenant Isolation**: Every document lives under `/users/{userId}/...` and is readable/writable solely by the authenticated user where `request.auth.uid == userId` and `resource.data.ownerId == request.auth.uid`. No cross-user reads or blanket `isSignedIn()` reads exist.
2. **Email Verification Gate**: All mutating operations (`create`, `update`, `delete`) require `request.auth.token.email_verified == true`.
3. **Parent Ownership Integrity (Master Gate)**: A `ScanFinding` under `/users/{userId}/scans/{scanId}/findings/{findingId}` cannot be created unless its parent `/users/{userId}/scans/{scanId}` exists (or is created in the same atomic batch via `getAfter()`) and belongs to `request.auth.uid`.
4. **Immutable Lineage**: `ownerId`, `scanId`, `findingId`, `fingerprint`, and `createdAt` are immutable after document creation.
5. **Temporal Integrity**: `createdAt` must equal `request.time` on create; `updatedAt` must equal `request.time` on both create and update.
6. **Strict Schema & Bounds**: Every string, number, enum, and list (`ignoreRules.size() <= 50`) is validated inside `isValidUserPreferences`, `isValidScanSummary`, and `isValidScanFinding` and enforced on both `create` and `update`. No shadow/unknown fields are allowed (`hasOnly`).
7. **Action-Based Updates**: Updates use `incoming().diff(existing()).affectedKeys().hasOnly(...)` so only legitimate mutable fields can be modified (`baselineScanId` on preferences; aggregate suppression/risk metrics on scan summaries; `suppressed` on findings).
8. **ID Poisoning Guard**: Every single-document operation (`get`, `create`, `update`, `delete`) validates path IDs via `isValidId()`.

## 2. The "Dirty Dozen" Adversarial Payloads (All Must Return `PERMISSION_DENIED`)

1. **Identity Spoofing (Cross-User Read)** — User B calls `get('/users/userA/scans/SCAN-1')`.
2. **Identity Spoofing (Owner Override on Create)** — User A creates `/users/userA/scans/SCAN-2` with `{ ownerId: 'userB', ... }`.
3. **Unverified Email Write** — Authenticated user with `email_verified: false` creates `/users/userA/scans/SCAN-3`.
4. **Shadow / Ghost Field Injection** — User A creates `/users/userA/settings/preferences` with extra field `{ isAdmin: true }`.
5. **Path Variable ID Poisoning** — User A creates `/users/userA/scans/<1300-char-invalid-id$!>` containing disallowed characters and length > 128.
6. **Orphaned Subcollection Finding** — User A creates `/users/userA/scans/MISSING-SCAN/findings/bm-123` with no parent scan document.
7. **Temporal Integrity Spoofing** — User A creates `/users/userA/scans/SCAN-4` with client timestamp `createdAt: new Date('2020-01-01')` instead of `serverTimestamp()`.
8. **Immutable Field Mutation** — User A updates `/users/userA/scans/SCAN-1` attempting to alter `target` or `createdAt` or `ownerId`.
9. **Value Poisoning on Whitelisted Update Key** — User A updates `/users/userA/scans/SCAN-1/findings/bm-abc` with `{ suppressed: "yes", updatedAt: serverTimestamp() }` (wrong type).
10. **Bounded Array Overflow** — User A creates `/users/userA/scans/SCAN-5` with `ignoreRules` containing 51 items (`size() > 50`).
11. **Invalid Enum / Score Out of Bounds** — User A creates `/users/userA/scans/SCAN-6/findings/bm-bad` with `{ severity: "apocalyptic", cvssScore: 99 }`.
12. **Blanket List Query / Missing Owner Filter** — User B calls `list('/users/userA/scans')` attempting to scrape another tenant's scan history.
