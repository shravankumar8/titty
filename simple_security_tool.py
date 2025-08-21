# simple_security_tool.py
import os
import re
from pathlib import Path
from typing import List, Dict, Any
from pydantic import BaseModel, Field
from portia.tool import Tool, ToolRunContext

class SecurityAssessmentArgs(BaseModel):
    """Arguments for security assessment."""
    folder_path: str = Field(..., description="Path to the downloaded repository folder")
    repo_name: str = Field(default="", description="Repository name for reporting")

class SimpleSecurityTool(Tool):
    """Simple security assessment tool for downloaded repositories."""
    security_patterns: Dict[str, Any] = {}
    id: str = "security_assessment_tool"
    name: str = "Security Assessment Tool"
    description: str = "Performs security analysis on downloaded repository folders"
    args_schema: type[BaseModel] = SecurityAssessmentArgs
    output_schema: tuple[str, str] = ("dict", "Security assessment report")
    
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        
        # Simple vulnerability patterns
        self.security_patterns = {
            "SQL Injection": {
                "patterns": [
                    r"SELECT.*\+.*",
                    r"INSERT.*\+.*",
                    r"UPDATE.*\+.*", 
                    r"DELETE.*\+.*",
                    r"query.*=.*\+",
                    r"execute\s*\(\s*[\"'][^\"']*[\"']\s*\+",
                    r"\.query\s*\(\s*[\"'][^\"']*[\"']\s*\+",
                ],
                "severity": "CRITICAL",
                "description": "Unsanitized user input allows SQL injection attacks"
            },
            "Hardcoded Credentials": {
                "patterns": [
                    r"password\s*=\s*[\"'][^\"']+[\"']",
                    r"secret\s*=\s*[\"'][^\"']+[\"']", 
                    r"api_key\s*=\s*[\"'][^\"']+[\"']",
                    r"token\s*=\s*[\"'][^\"']+[\"']",
                    r"key\s*=\s*[\"'][^\"']+[\"']",
                ],
                "severity": "CRITICAL", 
                "description": "Hardcoded credentials found in source code"
            },
            "Command Injection": {
                "patterns": [
                    r"exec\s*\(",
                    r"system\s*\(",
                    r"shell_exec\s*\(",
                    r"subprocess.*shell\s*=\s*True",
                    r"os\.system\s*\(",
                ],
                "severity": "HIGH",
                "description": "Command injection vulnerability through unsafe execution"
            },
            "Path Traversal": {
                "patterns": [
                    r"open\s*\(\s*.*\+",
                    r"file_get_contents\s*\(\s*.*\+",
                    r"readFile\s*\(\s*.*\+",
                    r"\.\.\/",
                    r"\.\.\\\\",
                ],
                "severity": "MEDIUM",
                "description": "Path traversal vulnerability in file operations"
            },
            "XSS Vulnerability": {
                "patterns": [
                    r"innerHTML\s*=",
                    r"document\.write\s*\(",
                    r"echo\s+.*\$_",
                    r"print\s+.*input",
                ],
                "severity": "HIGH",
                "description": "Cross-site scripting vulnerability through unescaped output"
            }
        }
        
        # File extensions to analyze
        self.code_extensions = {
            '.py', '.js', '.php', '.java', '.cpp', '.c', '.cs', 
            '.rb', '.go', '.rs', '.sql', '.jsp', '.asp', '.tsx', '.ts'
        }
    
    def run(self, context: ToolRunContext, folder_path: str, repo_name: str = "") -> Dict[str, Any]:
        """Run security assessment on the downloaded repository folder."""
        
        print(f"🔍 Starting security assessment of folder: {folder_path}")
        
        folder = Path(folder_path)
        if not folder.exists():
            return {"error": f"Folder not found: {folder_path}"}
        
        # Find all code files
        code_files = self._find_code_files(folder)
        print(f"📁 Found {len(code_files)} code files to analyze")
        
        # Analyze each file
        vulnerabilities = []
        for file_path in code_files:
            file_vulns = self._analyze_file(file_path)
            vulnerabilities.extend(file_vulns)
        
        # Generate report
        report = self._generate_report(vulnerabilities, repo_name, folder_path)
        
        print(f"✅ Security assessment complete. Found {len(vulnerabilities)} issues.")
        return report
    
    def _find_code_files(self, folder: Path) -> List[Path]:
        """Find all code files in the repository."""
        code_files = []
        
        for file_path in folder.rglob('*'):
            if file_path.is_file() and file_path.suffix.lower() in self.code_extensions:
                # Skip common non-essential directories
                skip_dirs = {'.git', 'node_modules', '__pycache__', '.pytest_cache', 'venv', 'env'}
                if not any(skip_dir in file_path.parts for skip_dir in skip_dirs):
                    code_files.append(file_path)
        
        return code_files
    
    def _analyze_file(self, file_path: Path) -> List[Dict[str, Any]]:
        """Analyze a single file for security vulnerabilities."""
        vulnerabilities = []
        
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
            lines = content.split('\n')
            
            for vuln_type, config in self.security_patterns.items():
                for pattern in config['patterns']:
                    for line_num, line in enumerate(lines, 1):
                        if re.search(pattern, line, re.IGNORECASE):
                            vulnerabilities.append({
                                'type': vuln_type,
                                'severity': config['severity'],
                                'description': config['description'],
                                'file': str(file_path.relative_to(file_path.parents[2])),  # Relative path
                                'line_number': line_num,
                                'code_line': line.strip(),
                                'pattern_matched': pattern
                            })
                            
        except Exception as e:
            print(f"⚠️  Error analyzing {file_path}: {e}")
        
        return vulnerabilities
    
    def _generate_report(self, vulnerabilities: List[Dict], repo_name: str, folder_path: str) -> Dict[str, Any]:
        """Generate a formatted security assessment report."""
        
        # Count by severity
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for vuln in vulnerabilities:
            severity_counts[vuln.get('severity', 'MEDIUM')] += 1
        
        # Group by vulnerability type
        grouped_vulns = {}
        for vuln in vulnerabilities:
            vuln_type = vuln['type']
            if vuln_type not in grouped_vulns:
                grouped_vulns[vuln_type] = []
            grouped_vulns[vuln_type].append(vuln)
        
        # Create formatted issues for each vulnerability type
        formatted_issues = []
        cve_counter = 12345  # Mock CVE numbers for demo
        
        for vuln_type, vulns in grouped_vulns.items():
            # Get the highest severity for this vulnerability type
            highest_severity = "LOW"
            for vuln in vulns:
                if vuln['severity'] == "CRITICAL":
                    highest_severity = "CRITICAL"
                elif vuln['severity'] == "HIGH" and highest_severity != "CRITICAL":
                    highest_severity = "HIGH"
                elif vuln['severity'] == "MEDIUM" and highest_severity not in ["CRITICAL", "HIGH"]:
                    highest_severity = "MEDIUM"
            
            # Get affected files
            affected_files = {}
            for vuln in vulns:
                file_path = vuln['file']
                line_num = vuln['line_number']
                if file_path not in affected_files:
                    affected_files[file_path] = []
                affected_files[file_path].append(line_num)
            
            # Format affected files for display
            file_list = []
            for file_path, lines in affected_files.items():
                if len(lines) == 1:
                    file_list.append(f"`{file_path}` (line {lines[0]})")
                else:
                    line_ranges = self._group_consecutive_lines(lines)
                    file_list.append(f"`{file_path}` (lines {', '.join(line_ranges)})")
            
            formatted_issue = {
                "title": vuln_type,
                "severity": highest_severity,
                "repository": repo_name or "Repository",
                "cve": f"CVE-2023-{cve_counter}",
                "status": "AWAITING APPROVAL",
                "description": vulns[0]['description'],
                "affected_files": file_list,
                "total_occurrences": len(vulns)
            }
            
            formatted_issues.append(formatted_issue)
            cve_counter += 1
        
        # Sort by severity (Critical first)
        severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        formatted_issues.sort(key=lambda x: severity_order.get(x['severity'], 0), reverse=True)
        
        return {
            "summary": {
                "repository": repo_name,
                "folder_analyzed": folder_path,
                "total_vulnerabilities": len(vulnerabilities),
                "severity_breakdown": severity_counts,
                "critical_issues": severity_counts["CRITICAL"],
                "high_issues": severity_counts["HIGH"]
            },
            "security_issues": formatted_issues,
            "raw_vulnerabilities": vulnerabilities  # For detailed analysis
        }
    
    def _group_consecutive_lines(self, lines: List[int]) -> List[str]:
        """Group consecutive line numbers for cleaner display."""
        lines.sort()
        ranges = []
        start = lines[0]
        end = lines[0]
        
        for line in lines[1:]:
            if line == end + 1:
                end = line
            else:
                if start == end:
                    ranges.append(str(start))
                else:
                    ranges.append(f"{start}-{end}")
                start = end = line
        
        if start == end:
            ranges.append(str(start))
        else:
            ranges.append(f"{start}-{end}")
        
        return ranges

# Create a simple test vulnerable repository
def create_test_vulnerable_repo():
    """Create a test repository with vulnerabilities for demo."""
    
    test_repo = Path("./test_vulnerable_repo")
    test_repo.mkdir(exist_ok=True)
    
    # Create vulnerable JavaScript file
    js_content = '''
// user.controller.js - Authentication Controller
const mysql = require('mysql');

class UserController {
    constructor() {
        this.db_password = "admin123";  // Hardcoded credential
        this.api_key = "sk-1234567890abcdef";  // Another credential
    }
    
    async loginUser(username, password) {
        // SQL Injection vulnerability
        const query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'";
        const result = await this.db.query(query);
        
        if (result.length > 0) {
            return { success: true, user: result[0] };
        }
        return { success: false };
    }
    
    async getUser(userId) {
        // Another SQL injection
        const sql = "SELECT * FROM users WHERE id = " + userId;
        return await this.db.query(sql);
    }
    
    renderProfile(userData) {
        // XSS vulnerability
        document.innerHTML = "<h1>Welcome " + userData.name + "</h1>";
    }
    
    executeCommand(cmd) {
        // Command injection
        const exec = require('child_process').exec;
        exec(cmd, (error, stdout, stderr) => {
            console.log(stdout);
        });
    }
}

module.exports = UserController;
'''
    
    # Create vulnerable Python file
    py_content = '''
import os
import sqlite3
import subprocess

# Hardcoded credentials
DATABASE_PASSWORD = "secret123"
API_TOKEN = "token_abc123def456"

def authenticate_user(username, password):
    """Authenticate user - vulnerable to SQL injection"""
    conn = sqlite3.connect('app.db')
    cursor = conn.cursor()
    
    # SQL Injection vulnerability
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
    cursor.execute(query)
    
    result = cursor.fetchone()
    conn.close()
    return result is not None

def get_file_content(filename):
    """Read file - vulnerable to path traversal"""
    # Path traversal vulnerability
    file_path = "/app/data/" + filename
    with open(file_path, 'r') as f:
        return f.read()

def run_system_command(command):
    """Execute system command - vulnerable to command injection"""
    # Command injection vulnerability
    os.system(command)
    
def backup_database(table_name):
    """Backup database table"""
    # Another command injection
    subprocess.call(f"mysqldump -u root -p{DATABASE_PASSWORD} mydb {table_name}", shell=True)

if __name__ == "__main__":
    # Test the vulnerable functions
    result = authenticate_user("admin", "password")
    print(f"Login result: {result}")
'''
    
    # Write the files
    (test_repo / "user.controller.js").write_text(js_content)
    (test_repo / "auth.py").write_text(py_content)
    (test_repo / "README.md").write_text("# Test Vulnerable Repository\nThis is for security testing.")
    
    print(f"✅ Created test vulnerable repository at: {test_repo}")
    return str(test_repo)

def test_security_tool():
    """Test the security assessment tool."""
    print("🧪 Testing Simple Security Assessment Tool")
    print("=" * 60)
    
    # Create test repository
    test_repo_path = create_test_vulnerable_repo()
    
    # Create and run the security tool
    security_tool = SimpleSecurityTool()
    
    # Mock ToolRunContext (in real usage, Portia provides this)
    class MockContext:
        pass
    
    context = MockContext()
    
    # Run security assessment
    result = security_tool.run(context, test_repo_path, "testuser/vulnerable-app")
    
    # Display results in the requested format
    print("\n🔍 SECURITY ASSESSMENT RESULTS")
    print("=" * 60)
    
    for issue in result['security_issues']:
        print(f"\n**{issue['title']}**")
        print(f"**{issue['severity']}**")
        print(f"Repository: {issue['repository']}")
        print(f"CVE: {issue['cve']}")
        print(f"Status: {issue['status']}")
        print(f"\n**Description**")
        print(issue['description'])
        print(f"\n**Affected Files**")
        for file_info in issue['affected_files']:
            print(file_info)
        print("-" * 40)
    
    print(f"\n📊 SUMMARY")
    print(f"Total vulnerabilities: {result['summary']['total_vulnerabilities']}")
    print(f"Critical issues: {result['summary']['critical_issues']}")
    print(f"High issues: {result['summary']['high_issues']}")

if __name__ == "__main__":
    test_security_tool()