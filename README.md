# piravel-auth

Every way a web app logs people in, with Laravel's names, in Python. The authentication layer
of [Piravel](https://github.com/Laozofficial/piravel), usable on its own.

| You want | Use | Laravel name |
| --- | --- | --- |
| Browser login with sessions and remember me | the `session` guard | Auth |
| Who may do what | `Gate`, policies | Gate |
| Password reset emails | `Password` | Password broker |
| API tokens for mobile apps and SPAs | `Sanctum`, `HasApiTokens` | Sanctum |
| Stateless JWTs you issue yourself | the `jwt` guard | tymon/jwt-auth |
| Your own OAuth 2.0 server | `Passport` | Passport |
| Log in with GitHub, Google, Apple, X, ... | `Socialite` | Socialite |
| A hosted identity service | `WorkOS`, `Auth0`, `Clerk`, `Firebase`, `Supabase`, `Okta`, `Keycloak`, `Cognito`, any OIDC issuer | (none) |

```powershell
pip install "git+https://github.com/Laozofficial/piravel-auth"
pip install "piravel-auth[bcrypt]"      # or [argon2], [rsa] for RSA/ES256 signing, [all]
```

Nothing is required beyond SnakeORM. Password hashing is PBKDF2 from the standard library;
HS256 JWTs sign and verify with the standard library; RS256 tokens from WorkOS, Auth0, Clerk,
Firebase and friends verify with the standard library too.

## Configuration

`config/auth.py` has Laravel's shape:

```python
config = {
    'defaults': {'guard': 'web', 'passwords': 'users'},
    'guards': {
        'web': {'driver': 'session', 'provider': 'users'},
        'api': {'driver': 'sanctum', 'provider': 'users'},
    },
    'providers': {'users': {'driver': 'model', 'model': 'app.Models.User'}},
    'passwords': {'users': {'provider': 'users', 'table': 'password_reset_tokens', 'expire': 60, 'throttle': 60}},
}
```

Guard drivers: `session`, `token`, `sanctum`, `jwt`, `passport`, `jwks`, `oidc`, `workos`,
`auth0`, `clerk`, `firebase`, `supabase`, `okta`, `keycloak`, `cognito`. Provider drivers:
`model`, `array`. Both lists grow with `Auth.extend()` and `Auth.provider()`.

## Sessions

```python
class User(Model, Authenticatable):
    fillable = ['name', 'email', 'password']
    hidden = ['password', 'remember_token']

if Auth.attempt({'email': email, 'password': password}, remember=True):
    return redirect('/dashboard')

Auth.user()          # the User, or None
Auth.check()         # True when logged in
Auth.id()
Auth.login(user)
Auth.loginUsingId(3)
Auth.logout()
Auth.guard('admin').attempt(...)
Auth.once(credentials)         # for this request only
Auth.basic()                   # HTTP Basic against the users table
```

`Auth.listen('login', callback)` hears every login; also `logout`, `failed`, `attempting`,
`authenticated`.

## Gate and policies

```python
Gate.define('edit-settings', lambda user: user.is_admin)
Gate.policy(Post, PostPolicy)

class PostPolicy(Policy):
    def update(this, user, post):
        return user.id == post.user_id

    def view(this, user=None, post=None):      # user=None means guests are asked too
        return post.published or (user and user.id == post.user_id)

Gate.allows('update', post)
Gate.authorize('update', post)         # raises AuthorizationException
Gate.forUser(other).denies('update', post)
Gate.inspect('update', post).message()
```

Policy methods may return a `Response` (`this.deny('Only the author.')`, `this.denyAsNotFound()`).
`Gate.before()` and `Gate.after()` work as in Laravel.

## Passwords

```python
Hash.make('secret')
Hash.check('secret', hashed)
Hash.needsRehash(hashed)

status = Password.sendResetLink({'email': email}, lambda user, token: mail.send(user, token))
status = Password.reset({'email': ..., 'token': ..., 'password': ...}, lambda user, password: user.update({'password': Hash.make(password)}))
status == Password.PASSWORD_RESET
```

## Sanctum: API tokens

Sanctum and Passport keep their tokens in database tables through SnakeORM models, the way Laravel's keep theirs through Eloquent, so they need `pip install "piravel-auth[tokens]"`. They load on first use: guards, hashing, password resets, JWT, Socialite and the identity services work with any ORM, or none.

```python
class User(Model, Authenticatable, HasApiTokens): ...

token = user.createToken('phone', ['orders:read']).plainTextToken   # show once: "3|k7Hd..."
request.user().tokenCan('orders:read')
user.tokens().delete()
```

The `sanctum` guard reads `Authorization: Bearer` and, like Laravel's, falls back to the web
session so a first-party SPA needs no token. Create the table with
`Sanctum.blueprint(table)` inside a migration.

## JWT

```python
'api': {'driver': 'jwt', 'provider': 'users', 'secret': env('JWT_SECRET'), 'ttl': 60, 'refresh_ttl': 20160}

token = Auth.guard('api').attempt({'email': ..., 'password': ...})    # a token or False
Auth.guard('api').user()                                              # from the bearer token
Auth.guard('api').refresh()
Auth.guard('api').logout()                                            # blacklists the token
Auth.guard('api').claims({'role': 'admin'}).fromUser(user)
```

Algorithms: HS256/384/512 (standard library), RS256/384/512 and ES256/384/512 (verify with the
standard library; sign with the `rsa` extra). `jwt.encode`, `jwt.decode` and `jwt.Jwks` are
there when you need the primitives.

## Passport: an OAuth 2.0 server

Grants: authorization code with PKCE, client credentials, password, refresh token, and personal
access tokens. Access tokens are signed JWTs whose ids are stored so they can be revoked.

```python
Passport.useKey(env('APP_KEY'))
Passport.tokensCan({'orders:read': 'See orders', 'orders:write': 'Place orders'})

server = Passport.server()
authorization = server.validateAuthorizationRequest(request)   # GET /oauth/authorize
redirectUrl = server.approveAuthorization(authorization, user)
tokens = server.respondToAccessTokenRequest(request)           # POST /oauth/token

class User(Model, Authenticatable, HasPassportTokens): ...
user.createToken('CLI', ['orders:read']).accessToken
```

`ClientRepository().create(userId, name, redirect)` returns the client and its plain secret.
Table blueprints: `Passport.blueprints()`.

## Socialite

```python
return redirect(Socialite.driver('github').redirect())        # /auth/github

githubUser = Socialite.driver('github').user()                 # /auth/github/callback
user = User.firstOrCreate({'github_id': githubUser.id}, {'name': githubUser.name, 'email': githubUser.email})
Auth.login(user)
```

Providers: github, google, facebook, gitlab, discord, microsoft, linkedin, x (twitter),
bitbucket, slack, apple, and `oidc` for any OpenID Connect issuer (`'issuer': 'https://...'`).
Configure them in `config/services.py` with `client_id`, `client_secret`, `redirect`.
`.scopes([...])`, `.with_({...})`, `.stateless()`, `.enablePKCE()` as in Laravel.

## Hosted identity services

Each service verifies that provider's tokens against its published keys and finds your user by
a column holding the provider's user id (or hands you a `GenericUser` made from the claims when
you keep no user table).

```python
'api': {'driver': 'workos', 'client_id': env('WORKOS_CLIENT_ID'), 'api_key': env('WORKOS_API_KEY'), 'provider': 'users', 'column': 'workos_id'}
'api': {'driver': 'auth0', 'domain': 'acme.us.auth0.com', 'client_id': ..., 'audience': 'https://api.acme.com'}
'api': {'driver': 'clerk', 'secret_key': env('CLERK_SECRET_KEY'), 'authorized_parties': ['https://acme.com']}
'api': {'driver': 'firebase', 'project_id': 'acme-prod'}
'api': {'driver': 'supabase', 'url': 'https://xyz.supabase.co', 'anon_key': ..., 'jwt_secret': ...}
'api': {'driver': 'okta', 'domain': 'acme.okta.com', 'client_id': ...}
'api': {'driver': 'jwks', 'jwks': 'https://issuer/.well-known/jwks.json', 'issuer': ..., 'audience': ...}
```

The service objects do the rest of each vendor's job:

```python
workos = WorkOS(apiKey, clientId)
url = workos.userManagement.authorizationUrl(redirectUri, provider='authkit', state=state)
result = workos.userManagement.authenticateWithCode(code)     # user + access_token + refresh_token
url = workos.sso.authorizationUrl(redirectUri, organization='org_...')

auth0 = Auth0(domain, clientId, clientSecret)
auth0.client.authorizationUrl(redirectUri, state)
auth0.client.exchangeCode(code, redirectUri)
auth0.logoutUrl(returnTo)

Firebase(projectId).verifyIdToken(idToken)
Supabase(url, anonKey, jwtSecret).signInWithPassword(email, password)
Clerk(secretKey).getUser(userId)
```

## Testing

`Http.fake({...})` answers every outbound request from a table, so OAuth and JWKS flows run in
tests without the network. `Sanctum.actingAs(user)` and `Passport.actingAs(user, scopes)` log a
user in with a token.

## Development

```powershell
pip install -e ".[dev]"
pytest
```

MIT licensed. See CONTRIBUTING.md.
