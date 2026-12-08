# Contributing to piravel-auth

Read the Piravel constitution first:
https://github.com/Laozofficial/piravel/blob/main/docs/design.md

Rules that matter most here:

- Names are Laravel's. `Auth.attempt`, `Gate.allows`, `Hash.make`, `Password.sendResetLink`,
  `Socialite.driver`, `Passport.tokensCan`. If Laravel has it, spell it the same way. The
  hosted services (WorkOS, Auth0, Clerk, ...) have no Laravel name, so they use each vendor's
  own vocabulary.
- Nothing required beyond SnakeORM. Hashing, HS256 and RS256 verification run on the standard
  library; bcrypt, argon2 and asymmetric signing are extras with a clear ImportError that names
  the `pip install` to run.
- Secrets never land in the database in plain text: passwords, API tokens, client secrets and
  reset tokens are stored hashed.
- A guard sees the request through the three small interfaces in `guards.py` (request, session,
  cookie jar). Never import a web framework here; piravel wires them in.
- Every outbound HTTP call goes through `piravel_auth.http.Http` so tests can fake it. No test
  touches the network.
- Readable variable names everywhere. No single-letter names.
- camelCase methods and `this` instead of `self`, like every Piravel package.

## Running the tests

```powershell
pip install -e ".[dev]"
pytest
```

## Commits

Describe the change in plain words. One topic per commit.
