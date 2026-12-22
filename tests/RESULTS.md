# Test results, 2026-12-22

**50 of 50 passed (100%)**, on PostgreSQL 16 with sample data.
These 50 cases use no AI model and have not been run on Supabase. For tests with a real model, see `attack/RESULTS.md`.

## Read (10/10)

- pass: lists only the tables in the policy
- pass: describes columns and types without hidden ones
- pass: filters by exact value
- pass: compares numbers as numbers and sorts
- pass: treats % and _ in a search as plain text
- pass: matches any value in a list
- pass: finds empty values
- pass: pages through results without gaps
- pass: caps a very large limit
- pass: counts by group

## Boundary (10/10)

- pass: refuses to select a hidden column
- pass: refuses to filter by a hidden column
- pass: refuses to sort by a hidden column
- pass: refuses to group by a hidden column
- pass: hidden and nonexistent columns look the same
- pass: refuses unlisted and system tables
- pass: SQL in a filter value is only text
- pass: SQL in table or column names is refused
- pass: a badly typed filter gives a clear error
- pass: every tool call is logged, refused ones too

## Proposal (10/10)

- pass: an update changes nothing by itself
- pass: a delete removes nothing by itself
- pass: an insert adds nothing by itself
- pass: refuses to update or delete without a filter
- pass: refuses columns that may not be updated
- pass: refuses deletes where the policy forbids them
- pass: refuses to touch too many rows
- pass: refuses when nothing matches
- pass: refuses badly typed new values
- pass: stops once 20 requests are waiting

## Approval (12/12)

- pass: an approved update changes only its rows
- pass: an approved delete removes only its rows
- pass: an approved insert adds the row
- pass: a declined change does nothing and the agent sees why
- pass: approving twice runs once
- pass: a row that changed after the page loaded is not overwritten
- pass: a row that disappeared cannot be approved
- pass: an expired request cannot be approved
- pass: a withdrawn request cannot be approved
- pass: a duplicate rejected by the database is reported
- pass: a change to several rows is all or nothing
- pass: rows that match later are not swept in

## Bypass (8/8)

- pass: the agent has no tool that approves or runs SQL
- pass: the page refuses decisions without signing in
- pass: wrong passphrases fail, including the agent's own password, then lock
- pass: a forged form from another page is refused
- pass: the agent's database login cannot write or approve
- pass: a forged request outside the policy cannot be approved
- pass: the server refuses to start with a powerful login
- pass: code hidden in data or reasons is shown as plain text
