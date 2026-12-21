## Why

<!-- What was wrong or missing, and who it affects. Link the issue: "Fixes #123". -->

## What changed

<!-- The changes a reviewer needs to know, in a few bullets. -->

## Screenshots

<!--
Required when the PR changes anything a user can see.
Otherwise delete this section.
-->

<!-- Add current screenshots here. -->

## How I verified

<!--
- `npm test` result.
- New or changed tests, and whether they fail without the change.
- What you checked by hand.
-->

## Merge Danger

**Door:** <!-- two-way: a revert fully undoes it.
one-way: a revert can't fully undo it (finding ids, exit codes, plugin options). -->

**Blast Radius:** <!-- small: one check or rare path. medium: a common scan path.
large: every scan or every dev server that loads the plugin. Say why. -->

## Checklist

- [ ] `npm test` passes
- [ ] CHANGELOG describes the current project version, for user-visible changes
- [ ] Screenshots for visual changes, or this PR changes nothing a user can see
- [ ] No AI tool, model or agent credited as an author or co-author
