
# Purpose: Verify that the audit logger can store and retrieve security events.

from security.audit_logger import log_event, get_audit_logs

# Insert a sample event without any sensitive information.
log_event(
    event_type="SYSTEM_TEST",
    description="Audit logging module test",
    status="SUCCESS",
    username="demo_user",
    details={
        "test": "audit_database",
        "result": "passed"
    }
)

# Retrieve and display the most recent audit event.
logs = get_audit_logs(limit=5)

print("Audit logging test completed.")
print("Number of retrieved records:", len(logs))

if logs:
    print("\nLatest audit record:")
    print(logs[0])
