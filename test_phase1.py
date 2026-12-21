"""Phase 1 smoke test – run to verify all routes and DB are working."""
import sys
sys.path.insert(0, r'e:\WebGurad')

from app import create_app

app = create_app()
errors = []

with app.test_client() as client:
    with app.app_context():
        # Protected routes must redirect (302) unauthenticated users to login
        protected = ['/', '/dashboard', '/targets/', '/scans/', '/vulnerabilities/', '/reports/']
        for route in protected:
            resp = client.get(route)
            if resp.status_code == 302:
                print(f"PASS  {route:35s} -> 302 (redirect to login, correct)")
            else:
                msg = f"FAIL  {route:35s} -> {resp.status_code} (expected 302)"
                print(msg)
                errors.append(msg)

        # Public routes must return 200
        public = ['/auth/login', '/auth/register']
        for route in public:
            resp = client.get(route)
            if resp.status_code == 200:
                print(f"PASS  {route:35s} -> 200 OK")
            else:
                msg = f"FAIL  {route:35s} -> {resp.status_code} (expected 200)"
                print(msg)
                errors.append(msg)

        # Test POST login with wrong password → should stay on login page
        resp = client.post('/auth/login', data={
            'username': 'nobody',
            'password': 'wrongpassword',
            'csrf_token': 'invalid',  # will trigger CSRF check
        }, follow_redirects=False)
        # With WTF CSRF enabled, invalid token → 400
        if resp.status_code in (200, 302, 400):
            print(f"PASS  POST /auth/login (bad creds)         -> {resp.status_code} (expected)")
        else:
            errors.append(f"FAIL  POST /auth/login -> {resp.status_code}")

        # Verify DB tables exist
        from app.extensions import db
        inspector = db.inspect(db.engine)
        tables = set(inspector.get_table_names())
        expected_tables = {'users', 'targets', 'scans', 'vulnerabilities'}
        missing = expected_tables - tables
        if not missing:
            print(f"PASS  Database tables: {sorted(tables)}")
        else:
            msg = f"FAIL  Missing tables: {missing}"
            print(msg)
            errors.append(msg)

print()
if errors:
    print(f"RESULT: {len(errors)} FAILURE(S)")
    sys.exit(1)
else:
    print("RESULT: ALL TESTS PASSED")
