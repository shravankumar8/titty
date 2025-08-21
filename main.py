# main.py - GitHub Repository Download POC
import os
import requests
import zipfile
import io
from pathlib import Path
from typing import Optional
from pydantic import BaseModel, Field, PrivateAttr
from portia.tool import Tool, ToolRunContext
from portia import Config, Portia, LLMProvider, InMemoryToolRegistry
from dotenv import load_dotenv
from simple_security_tool import SimpleSecurityTool

# Load environment variables
load_dotenv()

class GitHubRepoDownloadArgs(BaseModel):
    """Schema for GitHub repository download arguments."""
    owner: str = Field(..., description="GitHub repository owner")
    repo: str = Field(..., description="Repository name")
    branch: str = Field(default="main", description="Branch name")
    download_path: str = Field(default="./downloads", description="Download directory")

class GitHubRepoDownloadTool(Tool):
    """Downloads a complete GitHub repository as ZIP and extracts it."""
    
    id: str = "github_repo_download"
    name: str = "GitHub Repository Downloader"
    description: str = "Fetches individual file contents from GitHub repos for security analysis Downloads and extracts a complete GitHub repository"
    args_schema: type[BaseModel] = GitHubRepoDownloadArgs
    output_schema: tuple[str, str] = ("str", "The file contents as plain text")
    
    # Use PrivateAttr for storing the GitHub token
    _github_token: Optional[str] = PrivateAttr(default=None)
    
    def __init__(self, github_token: Optional[str] = None, **kwargs):
        super().__init__(**kwargs)
        self._github_token = github_token
    
    def run(self, context: ToolRunContext, owner: str, repo: str, branch: str = "main", download_path: str = "./downloads") -> str:
        """Download and extract the GitHub repository."""
        try:
            print(f"🔄 Starting download of {owner}/{repo} from branch {branch}...")
            
            # Create download directory
            download_dir = Path(download_path)
            download_dir.mkdir(parents=True, exist_ok=True)
            
            # GitHub API URL for repository archive
            url = f"https://api.github.com/repos/{owner}/{repo}/zipball/{branch}"
            
            # Setup headers
            headers = {
                "Accept": "application/vnd.github.v3+json",
                "User-Agent": "GitHub-Repo-Downloader"
            }
            
            if self._github_token:
                headers["Authorization"] = f"token {self._github_token}"
            
            # Download the repository
            print(f"📥 Downloading from: {url}")
            response = requests.get(url, headers=headers, stream=True)
            response.raise_for_status()
            
            # Extract ZIP file
            print("📂 Extracting repository...")
            with zipfile.ZipFile(io.BytesIO(response.content)) as zip_file:
                # Get root directory name from ZIP
                zip_contents = zip_file.namelist()
                if not zip_contents:
                    return f"❌ Empty repository archive for {owner}/{repo}"
                
                root_dir = zip_contents[0].split('/')[0]
                zip_file.extractall(download_dir)
                
                # Rename to cleaner format
                extracted_path = download_dir / root_dir
                final_path = download_dir / f"{owner}-{repo}-{branch}"
                
                if extracted_path.exists() and extracted_path != final_path:
                    if final_path.exists():
                        import shutil
                        shutil.rmtree(final_path)
                    extracted_path.rename(final_path)
                
                # Count files
                file_count = sum(1 for _ in final_path.rglob('*') if _.is_file())
                
            success_msg = f"✅ Successfully downloaded {owner}/{repo} (branch: {branch})\n"
            success_msg += f"📁 Location: {final_path}\n"
            success_msg += f"📄 Files extracted: {file_count}"
            
            print(success_msg)
            return success_msg
            
        except requests.exceptions.HTTPError as e:
            error_msg = f"❌ HTTP Error downloading {owner}/{repo}: {e}"
            print(error_msg)
            return error_msg
        except zipfile.BadZipFile:
            error_msg = f"❌ Invalid ZIP file received for {owner}/{repo}"
            print(error_msg)
            return error_msg
        except Exception as e:
            error_msg = f"❌ Unexpected error downloading {owner}/{repo}: {str(e)}"
            print(error_msg)
            return error_msg

class GuardianAgent:
    """Simple Guardian Agent for repository download and security analysis."""
    
    def __init__(self):
        print("🚀 Initializing Guardian Agent...")
        
        # Setup Google/Gemini configuration
        google_api_key = os.getenv('GOOGLE_API_KEY')
        github_token = os.getenv('GITHUB_TOKEN')
        
        if not google_api_key:
            print("⚠️  Warning: GOOGLE_API_KEY not found in environment")
        
        self.config = Config.from_default(
            llm_provider=LLMProvider.GOOGLE,
            default_model="google/gemini-1.5-flash",
            google_api_key=google_api_key
        )
        
        # Create tool registry with GitHub download tool
        self.tools = InMemoryToolRegistry.from_local_tools([
            GitHubRepoDownloadTool(github_token),
            SimpleSecurityTool()
        ])
        
        # Initialize Portia
        self.portia = Portia(
            config=self.config,
            tools=self.tools
        )
        
        print("✅ Guardian Agent initialized successfully!")
    def analyze_repository(self, owner: str, repo: str, branch: str = "main") -> dict:
        """Download and analyze a GitHub repository for security issues."""
        
        task = f"""
        I need you to download and perform security analysis on a GitHub repository:
        
        **Step 1: Download Repository**
        Use github_repo_download tool to download the repository:
        - Owner: {owner}
        - Repository: {repo}  
        - Branch: {branch}
        
        **Step 2: Security Analysis**
        After downloading, use security_assessment_tool to analyze the downloaded folder.
        The download tool will return the folder path - use that path for security analysis.
        
        **Step 3: Report Results**
        Provide a summary of:
        - Download status and location
        - Security vulnerabilities found
        - Critical and high severity issues
        - Recommended actions
        
        Please execute these steps in order and provide detailed results.
        """
        
        print(f"🔍 Starting analysis of {owner}/{repo}")
        
        try:
            result = self.portia.run(task)
            return result
        except Exception as e:
            error_msg = f"❌ Error during repository analysis: {str(e)}"
            print(error_msg)
            return {"error": error_msg}
      
    
    # def download_repository(self, owner: str, repo: str, branch: str = "main") -> str:
    #     """Download a GitHub repository using natural language task."""
        
    #     task = f"""
    #     Download the GitHub repository '{owner}/{repo}' from the '{branch}' branch.
    #     Save it to the ./downloads directory.
    #     """
        
    #     print(f"📋 Task: {task}")
    #     print("🤖 Executing with Portia...")
        
    #     try:
    #         result = self.portia.run(task)
    #         return result
    #     except Exception as e:
    #         error_msg = f"❌ Error executing download task: {str(e)}"
    #         print(error_msg)
    #         return error_msg

def demo_security_analysis():
    """Demo the simple security analysis workflow."""
    print("=" * 70)
    print("🛡️  SIMPLE GUARDIAN AGENT - SECURITY ANALYSIS DEMO")
    print("=" * 70)
    
    # Initialize agent
    agent = SimpleGuardianAgent()
    
    # Test repositories (you can change these)
    test_repos = [
        ("octocat", "Hello-World", "master"),
        # Add more repositories here for testing
    ]
    
    for owner, repo, branch in test_repos:
        print(f"\n🔍 ANALYZING: {owner}/{repo}")
        print("-" * 50)
        
        # Analyze repository
        result = agent.analyze_repository(owner, repo, branch)
        
        print("📊 ANALYSIS RESULT:")
        if hasattr(result, 'model_dump_json'):
            print(result.model_dump_json(indent=2))
        else:
            print(str(result))
        
        print("-" * 50)
    
    print(f"\n💡 Results saved in ./downloads directory")
    print("🔍 Check individual folders for downloaded repositories")
def quick_test():
    """Quick test with local vulnerable code."""
    print("🧪 QUICK TEST - Local Vulnerable Repository")
    print("=" * 60)
    
    # Create a local test repo with vulnerabilities
    test_repo = Path("downloads/shravankumar8-titty-master")
    test_repo.mkdir(exist_ok=True)
    
    # Create vulnerable files
    vulnerable_js = '''
const express = require('express');
const app = express();

// Hardcoded credentials
const db_password = "admin123";
const secret_key = "my_secret_key_2023";

app.post('/login', (req, res) => {
    const { username, password } = req.body;
    
    // SQL Injection vulnerability
    const query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'";
    
    db.query(query, (err, results) => {
        if (results.length > 0) {
            res.json({ success: true });
        } else {
            res.json({ success: false });
        }
    });
});

app.get('/user/:id', (req, res) => {
    // Another SQL injection
    const userId = req.params.id;
    const sql = "SELECT * FROM users WHERE id = " + userId;
    db.query(sql, (err, results) => {
        res.json(results);
    });
});
'''
    
    (test_repo / "app.js").write_text(vulnerable_js)
    
    # Test security tool directly
    security_tool = SimpleSecurityTool()
    
    class MockContext:
        pass
    
    result = security_tool.run(MockContext(), str(test_repo), "test/vulnerable-app")
    
    # Display results in requested format
    print("\n🔍 SECURITY ASSESSMENT RESULTS")
    print("=" * 50)
    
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
    
    # Cleanup
    import shutil
    shutil.rmtree(test_repo)
    
    print(f"\n✅ Quick test completed!")

def main():
    """Main POC demonstration."""
    print("=" * 60)
    print("🛡️  GUARDIAN AGENT - GitHub Repository Download POC")
    print("=" * 60)
    
    # Fixed test repositories to download
    test_repos = [
        ("shravankumar8", "titty", "master"),
      
    ]
    
    try:
        # Initialize Guardian Agent
        agent = GuardianAgent()
        
        print(f"\n📦 Will download {len(test_repos)} repositories:")
        for owner, repo, branch in test_repos:
            print(f"  - {owner}/{repo} ({branch})")
        
        print("\n" + "="*50)
        
        # Download each repository
        for i, (owner, repo, branch) in enumerate(test_repos, 1):
            print(f"\n🔄 [{i}/{len(test_repos)}] Downloading {owner}/{repo}...")
            print("-" * 40)
            
            result = agent.download_repository(owner, repo, branch)
            
            print(f"📊 Result for {owner}/{repo}:")
            if hasattr(result, 'model_dump_json'):
                print(result.model_dump_json(indent=2))
            else:
                print(str(result))
            
            print("-" * 40)
        
        print("\n" + "="*60)
        print("🎉 POC completed successfully!")
        
        # Show what was downloaded
        downloads_dir = Path("./downloads")
        if downloads_dir.exists():
            downloaded_folders = [d for d in downloads_dir.iterdir() if d.is_dir()]
            print(f"\n📁 Downloaded repositories ({len(downloaded_folders)}):")
            for folder in downloaded_folders:
                file_count = sum(1 for _ in folder.rglob('*') if _.is_file())
                print(f"  - {folder.name} ({file_count} files)")
        
    except Exception as e:
        print(f"\n❌ POC failed with error: {str(e)}")
        import traceback
        traceback.print_exc()

def test_direct_tool():
    """
    Test the tool directly without Portia orchestration.
    Note: This is disabled because ToolRunContext requires complex initialization.
    Use the main() function instead which uses Portia orchestration properly.
    """
    print("\n" + "="*50)
    print("🧪 DIRECT TOOL TEST - DISABLED")
    print("="*50)
    print("Direct tool testing requires complex ToolRunContext setup.")
    print("Use the main() function instead for proper Portia orchestration.")
    
    # The following code is commented out due to ToolRunContext complexity:
    # github_token = os.getenv('GITHUB_TOKEN')
    # tool = GitHubRepoDownloadTool(github_token)
    # 
    # from portia.tool import ToolRunContext
    # context = ToolRunContext()  # This requires many parameters
    # 
    # result = tool.run(
    #     context=context,
    #     owner="octocat",
    #     repo="Hello-World",
    #     branch="master",
    #     download_path="./direct_test"
    # )
    # 
    # print(f"🔧 Direct tool result: {result}")

if __name__ == "__main__":
    # Run main POC
    # main()
    quick_test()
    
    # Direct tool test disabled due to ToolRunContext complexity
    # Use the main() function instead which uses Portia orchestration
    
    print(f"\n💡 Tip: Check the './downloads' directory for downloaded repositories!")
    print("🔑 Make sure to set GOOGLE_API_KEY and optionally GITHUB_TOKEN in your .env file")