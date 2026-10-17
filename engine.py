import time
from db import get_db_connection
from scanner import run_bandit, run_pip_audit

def execute_scan(scan_id: int, project_id: int, target_path: str):
    """Orchestrates security tools execution and persists results to SQLite."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Update scan status to running
    cursor.execute(
        "UPDATE scans SET status = ?, started_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?",
        ("running", scan_id)
    )
    conn.commit()
    
    tools = [
        ("bandit", lambda: run_bandit(target_path)),
        ("pip-audit", lambda: run_pip_audit(target_path))
    ]
    
    files_scanned = 0
    has_errors = False

    for tool_name, tool_func in tools:
        started_at = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        res = tool_func()
        finished_at = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        
        state = res.get("state", "failed")
        message = res.get("message")
        
        if state == "failed":
            has_errors = True
            
        # Insert tool result record
        cursor.execute(
            """INSERT INTO scan_tool_results 
               (scan_id, tool_name, state, message, started_at, finished_at) 
               VALUES (?, ?, ?, ?, ?, ?)""",
            (scan_id, tool_name, state, message, started_at, finished_at)
        )
        tool_result_id = cursor.lastrowid
        
        # If tool succeeded and returned findings data, store them
        if state == "succeeded" and "data" in res:
            data = res["data"]
            # Example parsing for Bandit output format
            if tool_name == "bandit" and isinstance(data, dict):
                results = data.get("results", [])
                files_scanned += len(results)
                for item in results:
                    cursor.execute(
                        """INSERT INTO findings 
                           (scan_id, tool_result_id, fingerprint, category, title, severity, verification, file_path, line_number, rule_id, description, recommendation)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            scan_id,
                            tool_result_id,
                            item.get("issue_cwe", "UNKNOWN") + ":" + item.get("filename", "") + ":" + str(item.get("line_number", 0)),
                            "code",
                            item.get("test_name", "Bandit Finding"),
                            item.get("issue_severity", "medium").lower(),
                            "suspected",
                            item.get("filename"),
                            item.get("line_number"),
                            item.get("test_id"),
                            item.get("issue_text"),
                            item.get("more_info")
                        )
                    )

    conn.commit()
    
    # Finalize scan status
    final_status = "completed_with_errors" if has_errors else "completed"
    cursor.execute(
        """UPDATE scans 
           SET status = ?, files_scanned = ?, finished_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') 
           WHERE id = ?""",
        (final_status, files_scanned, scan_id)
    )
    conn.commit()
    conn.close()