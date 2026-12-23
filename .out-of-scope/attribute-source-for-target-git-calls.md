# An attribute source for the review's git calls in the target

MARA does not give the git calls a review makes in its target, its own or an L0 tool's, an attribute source of an
empty tree (`GIT_ATTR_SOURCE`) to keep the target's `.gitattributes` from selecting a filter or textconv driver. What
keeps those drivers from running is that no such call reads content, and a test holds that:
`tests/test_git_subprocess_bounds.py::test_no_git_call_of_a_review_runs_a_filter_textconv_or_external_diff_the_host_or_the_target_defines`,
beside the comment above `GIT_SAFE_CONFIG` in `mara.context.repo_map`.

## Why this is out of scope

The owner decided on 2026-12-23 that the test of #688 is the guard, and that an attribute source would add little to
it for its cost: the decision and its reasons, measured, are in the comment on #687
(https://github.com/chinchiang/MultiAgentAlpha/issues/687#issuecomment-7992155084).

## Prior requests

- #687: "Review git calls could read attributes from an empty tree of the target's object format" (split from #667,
  direction 3 of its body)
