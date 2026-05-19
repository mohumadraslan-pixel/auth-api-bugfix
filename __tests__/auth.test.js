const request = require("supertest");
const jwt = require("jsonwebtoken");
const { app, db } = require("../src/app");

// Clean DB before each test
beforeEach(() => {
  db.exec("DELETE FROM users; DELETE FROM invalidated_tokens;");
});

// Helper: register + login a user, returns { token, userId }
async function registerAndLogin(username = "alice", password = "SecurePass123!") {
  await request(app).post("/register").send({ username, password, email: `${username}@test.com` });
  const res = await request(app).post("/login").send({ username, password });
  return { token: res.body.token, userId: res.body.user?.id };
}

// ── BUG-1: JWT secret should come from environment variable ──────────────────
// This test FAILS because the app hardcodes "secret" instead of process.env.JWT_SECRET
describe("BUG-1: JWT secret must come from environment", () => {
  test("Token must be signed with JWT_SECRET env var, not hardcoded 'secret'", async () => {
    // Set the env var to something specific
    const originalSecret = process.env.JWT_SECRET;
    process.env.JWT_SECRET = "super-secure-production-secret-256bit";

    const { token } = await registerAndLogin();

    // If the app used the env var, jwt.verify with it should succeed
    // If it used hardcoded "secret", this will throw
    expect(() => {
      jwt.verify(token, process.env.JWT_SECRET);
    }).not.toThrow();

    // Restore
    process.env.JWT_SECRET = originalSecret;
  });

  test("Hardcoded 'secret' must not be used as JWT signing key", async () => {
    const { token } = await registerAndLogin();
    // A token signed with hardcoded "secret" would verify with "secret"
    // We expect the app to use the env var — so verifying with "secret" should fail
    // (once the bug is fixed, this test passes)
    expect(() => {
      jwt.verify(token, "secret");
    }).toThrow();
  });
});

// ── BUG-2: bcrypt.compare arguments are reversed ─────────────────────────────
// Login will always return 401 because bcrypt.compare(hash, password) never matches
describe("BUG-2: bcrypt.compare arguments are reversed", () => {
  test("Login with correct password must return 200 and a token", async () => {
    await request(app).post("/register").send({
      username: "bob",
      password: "MyPassword99!",
      email: "bob@test.com",
    });

    const res = await request(app).post("/login").send({
      username: "bob",
      password: "MyPassword99!",
    });

    // This FAILS because bcrypt.compare(hash, password) never matches
    expect(res.status).toBe(200);
    expect(res.body.token).toBeDefined();
  });

  test("Login with wrong password must return 401", async () => {
    await request(app).post("/register").send({
      username: "carol",
      password: "RightPass1!",
      email: "carol@test.com",
    });
    const res = await request(app).post("/login").send({
      username: "carol",
      password: "WrongPass99!",
    });
    expect(res.status).toBe(401);
  });
});

// ── BUG-3: Token expiry is 30 days — must be 15 minutes for sensitive APIs ───
describe("BUG-3: Token expiry must be ≤ 15 minutes", () => {
  test("JWT access token must expire in 15 minutes or less", async () => {
    const { token } = await registerAndLogin();
    const decoded = jwt.decode(token);
    const expiresInSeconds = decoded.exp - decoded.iat;
    const fifteenMinutes = 15 * 60;
    // BUG: token is currently 30 days (2592000 seconds)
    expect(expiresInSeconds).toBeLessThanOrEqual(fifteenMinutes);
  });
});

// ── BUG-4: SQL injection via string concatenation ────────────────────────────
describe("BUG-4: SQL injection vulnerability in login", () => {
  test("SQL injection payload must NOT bypass authentication", async () => {
    // Register a victim user
    await request(app).post("/register").send({
      username: "victim",
      password: "VictimPass1!",
      email: "victim@test.com",
    });

    // Classic SQL injection: ' OR '1'='1
    const res = await request(app).post("/login").send({
      username: "' OR '1'='1",
      password: "anything",
    });

    // Should be 401, not 200
    // BUG: the string-concatenated query returns the first user in the table
    expect(res.status).toBe(401);
    expect(res.body.token).toBeUndefined();
  });

  test("Username with special SQL characters must be handled safely", async () => {
    await request(app).post("/register").send({
      username: "safe_user",
      password: "SafePass1!",
      email: "safe@test.com",
    });
    const res = await request(app).post("/login").send({
      username: "safe_user'; DROP TABLE users; --",
      password: "SafePass1!",
    });
    expect(res.status).toBe(401);
  });
});

// ── BUG-5: Password reset doesn't invalidate old JWT tokens ──────────────────
describe("BUG-5: Old tokens must be invalid after password reset", () => {
  test("JWT issued before password reset must be rejected afterward", async () => {
    // Get a valid token before reset
    const { token: oldToken } = await registerAndLogin("dave", "OldPass1!");

    // Verify old token works before reset
    const profileBefore = await request(app)
      .get("/profile")
      .set("Authorization", `Bearer ${oldToken}`);
    expect(profileBefore.status).toBe(200);

    // Request and execute password reset
    const resetReq = await request(app)
      .post("/request-reset")
      .send({ email: "dave@test.com" });
    const { resetToken } = resetReq.body;

    await request(app).post("/reset-password").send({
      resetToken,
      newPassword: "NewSecurePass99!",
    });

    // BUG: Old token still works after password change
    // After the fix, this must return 401
    const profileAfter = await request(app)
      .get("/profile")
      .set("Authorization", `Bearer ${oldToken}`);
    expect(profileAfter.status).toBe(401);
  });
});
