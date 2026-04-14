#!/usr/bin/env python3
"""
Log Keyword Scanner
A simple utility to search for keywords in all .log files in a directory.
Displays distinct matching lines for each log file.
"""

import os
import sys
from pathlib import Path
from collections import defaultdict
import re


class LogKeywordScanner:
    """Scanner to search for keywords in log files"""
    
    def __init__(self, search_path=None):
        """
        Initialize the scanner with a search path
        
        Args:
            search_path: Path to search for log files (default: current directory)
        """
        self.search_path = search_path or os.getcwd()
        self.results = defaultdict(list)
        self.seen_jids = set()  # Track sidekiq job IDs to filter retries
    
    def find_log_files(self):
        """
        Find all .log files in the search path recursively
        
        Returns:
            List of paths to .log files
        """
        log_files = []
        search_dir = Path(self.search_path)
        
        # Files to exclude from search
        excluded_files = [
            'terraform-registry-api.log',
        ]
        
        print(f"\n🔍 Searching for .log files in: {self.search_path}")
        
        try:
            # Recursively find all .log files
            all_log_files = list(search_dir.rglob('*.log'))
            
            # Filter out excluded files
            log_files = [f for f in all_log_files if f.name not in excluded_files]
            
            excluded_count = len(all_log_files) - len(log_files)
            if excluded_count > 0:
                print(f"ℹ️  Excluded {excluded_count} file(s): {', '.join(excluded_files)}")
            
            print(f"✅ Found {len(log_files)} log file(s) to search")
        except Exception as e:
            print(f"❌ Error searching for log files: {e}")
            return []
        
        return log_files
    
    def _normalize_line(self, line):
        """
        Normalize a log line for deduplication by removing variable parts
        
        Args:
            line: Log line to normalize
            
        Returns:
            Normalized line for comparison
        """
        normalized = line
        
        # Remove process IDs like [1576], [1580], etc.
        normalized = re.sub(r'\[\d+\]', '[PID]', normalized)
        
        # Remove nginx process IDs like 201#201, 202#202, etc.
        normalized = re.sub(r'\d+#\d+', 'PID#PID', normalized)
        
        # Remove nginx connection IDs like *1, *3, *5, etc.
        normalized = re.sub(r'\*\d+', '*ID', normalized)
        
        # Remove timestamps (common formats)
        # Format: 2026-04-08 03:14:13
        normalized = re.sub(r'\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}', 'TIMESTAMP', normalized)
        
        # Format: Nginx timestamp - 2026/04/08 01:15:39
        normalized = re.sub(r'\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}', 'TIMESTAMP', normalized)
        
        # Format: ISO 8601 with microseconds - 2026-04-08T01:17:20.778854Z
        normalized = re.sub(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z', 'TIMESTAMP', normalized)
        
        # Format: Generic @timestamp field in JSON logs
        normalized = re.sub(r'"@timestamp":"[^"]*"', '"@timestamp":"TIMESTAMP"', normalized)
        
        # Remove UUIDs
        normalized = re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', 'UUID', normalized, flags=re.IGNORECASE)
        
        # Remove Sidekiq job IDs (32 hex chars without dashes)
        normalized = re.sub(r'"jid":"[0-9a-f]{24,32}"', '"jid":"JID"', normalized, flags=re.IGNORECASE)
        
        # Remove Sidekiq thread IDs
        normalized = re.sub(r'tid=[0-9a-z]+\b', 'tid=TID', normalized)
        
        # Remove Sidekiq process IDs
        normalized = re.sub(r'pid=\d+\b', 'pid=PID', normalized)
        
        # Remove numeric IDs (id=123, run_id=456, etc.)
        normalized = re.sub(r'\b(?:id|run_id|class_id)=\d+\b', 'id=ID', normalized)
        
        # Remove epoch timestamps in JSON (created_at, enqueued_at, failed_at, retried_at)
        normalized = re.sub(r'"(?:created_at|enqueued_at|failed_at|retried_at)":\d+\.?\d*', '"timestamp":EPOCH', normalized)
        
        # Remove IP addresses
        normalized = re.sub(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', 'IP', normalized)
        
        # Remove trace/span IDs
        normalized = re.sub(r'"trace_id":"?\d+"?', '"trace_id":"ID"', normalized)
        normalized = re.sub(r'"span_id":"?\d+"?', '"span_id":"ID"', normalized)
        
        # Remove request IDs
        normalized = re.sub(r'"request_id":"[^"]*"', '"request_id":"ID"', normalized)
        
        # Remove remote_ip values
        normalized = re.sub(r'"remote_ip":"[^"]*"', '"remote_ip":"IP"', normalized)
        
        # Remove port numbers (like :8200, :5432, etc.)
        normalized = re.sub(r':\d{2,5}\b', ':PORT', normalized)
        
        # Remove session/connection IDs in vault logs
        normalized = re.sub(r'session_id[=:]\s*"?[a-zA-Z0-9-]+"?', 'session_id=ID', normalized)
        normalized = re.sub(r'conn_id[=:]\s*"?[a-zA-Z0-9-]+"?', 'conn_id=ID', normalized)
        
        # Remove hex memory addresses (like 0x7f8a3c000000)
        normalized = re.sub(r'0x[0-9a-fA-F]+', '0xADDR', normalized)
        
        return normalized
    
    def _is_noise_line(self, line):
        """
        Check if a line is just noise (browser requests, health checks, etc.)
        
        Args:
            line: Log line to check
            
        Returns:
            True if line should be filtered out, False otherwise
        """
        # Filter out browser user agent strings
        noise_patterns = [
            'Mozilla/',
            'AppleWebKit/',
            'Chrome/',
            'Safari/',
            'kube-probe/',
            'tfc-agent/',
            'user_agent',
        ]
        
        # Filter out successful HTTP status codes in INFO logs
        if '[INFO]' in line and ('"status":200' in line or '"status":204' in line):
            # Check if it contains any noise patterns
            for pattern in noise_patterns:
                if pattern in line:
                    return True
        
        # Filter out health check requests
        if '/_health_check' in line and '"status":200' in line:
            return True
        
        # Filter out successful API requests with user agents
        if '"method":"GET"' in line and '"status":200' in line:
            for pattern in ['Mozilla/', 'kube-probe/', 'tfc-agent/']:
                if pattern in line:
                    return True
        
        # Filter out sidekiq INFO lines that just have "error" in worker names
        if 'INFO' in line:
            sidekiq_noise = [
                'TaskResultsErroredWorker',  # Worker class name
                'task_result_errored_worker',  # Cron job name
                'FailedJobWorker',  # Worker that processes failed jobs
            ]
            for pattern in sidekiq_noise:
                if pattern in line:
                    return True
        
        # Filter out sidekiq INFO commit status messages with "errored" in description
        if '[INFO]' in line and 'commit_status_description' in line and 'errored' in line:
            return True
        
        # Filter out lines with empty error arrays in sidekiq logs
        sidekiq_empty_errors = [
            'policy_checks_errored=[]',
            'cost_estimates_errored=[]',
            'policy_evaluations_errored=[]',
            'results_errored=[]',
        ]
        for pattern in sidekiq_empty_errors:
            if pattern in line:
                return True
        
        # Filter out sidekiq worker start/finish messages with "error" in worker name
        if 'msg=Worker start' in line or 'msg=Worker finish' in line:
            if 'ErroredWorker' in line or 'FailedJobWorker' in line:
                return True
        
        # Filter out ALL sidekiq INFO-level worker lifecycle events (start/done/finish)
        # These are routine and contain keywords in class names, not actual errors
        if '[INFO]' in line or 'INFO:' in line:
            # Sidekiq worker start messages: "jid=... INFO: start"
            if 'jid=' in line and 'INFO: start' in line and 'class=' in line:
                return True
            
            # Sidekiq worker done messages: "jid=... INFO: done"
            if 'jid=' in line and 'INFO: done' in line and ('class=' in line or 'elapsed=' in line):
                return True
            
            # Rails logger worker messages: "[INFO] msg=Worker start worker=..."
            if 'msg=Worker start worker=' in line:
                return True
            
            # Rails logger worker messages: "[INFO] msg=Worker finish worker=..."
            if 'msg=Worker finish worker=' in line:
                return True
        
        # Filter out vault INFO logs with "errored" status fields
        if '"@level":"info"' in line and '"errored":' in line:
            return True
        
        # Filter out vault "goodbye" messages with errored status
        if '"@message":"goodbye!"' in line and '"errored":' in line:
            return True
        
        # Filter out datadog agent connection errors (not TFE core issues)
        if 'ERROR -- ddtrace' in line and 'agent unreachable' in line:
            return True
        
        # Filter out Puma configuration warnings
        if 'WARNING hook before_worker_boot failed' in line and 'Puma::DSL::Settings' in line:
            return True
        
        # Filter out successful HTTP requests (200, 302, 304 redirects/success)
        if '"status":200' in line or '"status":302' in line or '"status":304' in line:
            return True
        
        # Filter out routine audit log entries that just happen to contain "error" in action field
        if '[Audit Log]' in line and '"action":"errored"' in line:
            return True
        
        # Filter out atlas logs with null auth_error_code (no actual auth error)
        if '"auth_error_code":null' in line:
            return True
        
        # Filter out sidekiq job retries (only keep first occurrence of each jid)
        if '"jid":' in line and 'retry_count' in line:
            # Extract jid from JSON
            jid_match = re.search(r'"jid":"([^"]+)"', line)
            if jid_match:
                jid = jid_match.group(1)
                
                if '"retry_count":0' in line:
                    # First failure - keep it if we haven't seen this jid before
                    if jid in self.seen_jids:
                        return True  # Already saw this jid, filter it
                    self.seen_jids.add(jid)
                    return False  # Keep first occurrence
                else:
                    # This is a retry (retry_count > 0), always filter it
                    return True
        
        return False
    
    def search_file(self, file_path, keyword, context_lines=3, use_regex=False):
        """
        Search for keyword in a single log file (case-insensitive)
        
        Args:
            file_path: Path to the log file
            keyword: Keyword to search for (can be regex pattern if use_regex=True)
            context_lines: Number of lines before/after to show (default: 3)
            use_regex: If True, treat keyword as regex pattern (default: False)
            
        Returns:
            List of distinct matching lines with duplicate counts and context
        """
        from collections import deque
        
        matches = {}  # Use dict to store normalized -> match info mapping
        keyword_lower = keyword.lower()
        
        # Compile regex pattern if needed
        regex_pattern = None
        if use_regex:
            try:
                regex_pattern = re.compile(keyword, re.IGNORECASE)
            except re.error as e:
                print(f"⚠️  Invalid regex pattern '{keyword}': {e}")
                return []
        
        before_buffer = deque(maxlen=context_lines)  # Rolling buffer of previous lines
        lines_after_match = 0  # Counter for lines after a match
        current_match_key = None  # Track which match we're collecting context for
        
        try:
            all_lines = []
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                all_lines = f.readlines()
            
            for line_num, line in enumerate(all_lines, start=1):
                line_stripped = line.strip()
                
                # Perform search (regex or literal)
                is_match = False
                if use_regex:
                    is_match = regex_pattern.search(line_stripped) is not None
                else:
                    is_match = keyword_lower in line_stripped.lower()
                
                if is_match:
                    # Filter out noise lines (browser requests, health checks)
                    if self._is_noise_line(line_stripped):
                        continue
                    
                    # Normalize the line for deduplication
                    normalized = self._normalize_line(line_stripped)
                    
                    # Track first occurrence and count duplicates
                    if normalized not in matches:
                        # Capture context: lines before
                        context_before = list(before_buffer)
                        
                        # Capture context: lines after
                        context_after = []
                        for i in range(1, context_lines + 1):
                            if line_num - 1 + i < len(all_lines):
                                context_after.append((line_num + i, all_lines[line_num - 1 + i].strip()))
                        
                        matches[normalized] = {
                            'line_num': line_num,
                            'content': line_stripped,
                            'count': 1,
                            'context_before': context_before,
                            'context_after': context_after
                        }
                    else:
                        matches[normalized]['count'] += 1
                
                # Add current line to the rolling buffer for context
                before_buffer.append((line_num, line_stripped))
                        
        except Exception as e:
            print(f"⚠️  Error reading {file_path.name}: {e}")
            return []
        
        # Sort by line number and return as list of dicts
        sorted_matches = sorted(matches.values(), key=lambda x: x['line_num'])
        return sorted_matches
    
    def search_all_logs(self, keyword, use_regex=False):
        """
        Search for keyword in all log files
        
        Args:
            keyword: Keyword to search for (can be regex pattern if use_regex=True)
            use_regex: If True, treat keyword as regex pattern (default: False)
            
        Returns:
            Dictionary with log file names as keys and matching lines as values
        """
        # Reset seen jids for each search
        self.seen_jids = set()
        
        log_files = self.find_log_files()
        
        if not log_files:
            print("❌ No log files found!")
            return {}
        
        search_type = "regex pattern" if use_regex else "keyword"
        print(f"\n🔎 Searching for {search_type}: '{keyword}' (case-insensitive)\n")
        print("=" * 80)
        
        results = {}
        total_matches = 0
        files_with_matches = 0
        
        for log_file in log_files:
            matches = self.search_file(log_file, keyword, use_regex=use_regex)
            
            if matches:
                files_with_matches += 1
                total_matches += len(matches)
                
                # Store relative path for cleaner display
                try:
                    relative_path = log_file.relative_to(self.search_path)
                except ValueError:
                    relative_path = log_file
                
                results[str(relative_path)] = matches
                
                # Display results for this file
                print(f"\n📄 File: {relative_path}")
                print(f"   Found {len(matches)} distinct line(s) matching '{keyword}':\n")
                
                for match in matches:
                    line_num = match['line_num']
                    content = match['content']
                    count = match.get('count', 1)
                    context_before = match.get('context_before', [])
                    context_after = match.get('context_after', [])
                    
                    # Show context lines before
                    if context_before:
                        for ctx_line_num, ctx_content in context_before:
                            print(f"        {ctx_line_num:6d} | {ctx_content}")
                    
                    # Show the matching line with emphasis
                    if count > 1:
                        print(f"   >>>  {line_num:6d} > {content}  [{count} occurrences]")
                    else:
                        print(f"   >>>  {line_num:6d} > {content}")
                    
                    # Show context lines after
                    if context_after:
                        for ctx_line_num, ctx_content in context_after:
                            print(f"        {ctx_line_num:6d} | {ctx_content}")
                    
                    print()  # Blank line between matches
                
                print("-" * 80)
        
        # Print summary
        print("\n" + "=" * 80)
        print(f"📊 SUMMARY:")
        print(f"   Total log files scanned: {len(log_files)}")
        print(f"   Files with matches: {files_with_matches}")
        print(f"   Total distinct lines found: {total_matches}")
        print("=" * 80)
        
        return results
    
    def export_results(self, results, output_file='search_results.txt'):
        """
        Export search results to a text file
        
        Args:
            results: Dictionary of search results
            output_file: Name of output file
        """
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write("=" * 80 + "\n")
                f.write("LOG KEYWORD SEARCH RESULTS\n")
                f.write("=" * 80 + "\n\n")
                
                for file_name, matches in results.items():
                    f.write(f"\nFile: {file_name}\n")
                    f.write(f"Found {len(matches)} distinct line(s):\n")
                    f.write("-" * 80 + "\n")
                    
                    for match in matches:
                        count = match.get('count', 1)
                        line_num = match['line_num']
                        content = match['content']
                        context_before = match.get('context_before', [])
                        context_after = match.get('context_after', [])
                        
                        # Write context lines before
                        if context_before:
                            for ctx_line_num, ctx_content in context_before:
                                f.write(f"     {ctx_line_num:6d} | {ctx_content}\n")
                        
                        # Write the matching line
                        if count > 1:
                            f.write(f">>>  {line_num:6d} > {content}  [{count} occurrences]\n")
                        else:
                            f.write(f">>>  {line_num:6d} > {content}\n")
                        
                        # Write context lines after
                        if context_after:
                            for ctx_line_num, ctx_content in context_after:
                                f.write(f"     {ctx_line_num:6d} | {ctx_content}\n")
                        
                        f.write("\n")  # Blank line between matches
                    
                    f.write("-" * 80 + "\n")
            
            print(f"\n💾 Results exported to: {output_file}")
            
        except Exception as e:
            print(f"❌ Error exporting results: {e}")


def main():
    """Main function to run the log keyword scanner"""
    print("=" * 80)
    print("📋 LOG KEYWORD SCANNER")
    print("=" * 80)
    
    # Get search path from user or use current directory
    print("\nEnter the directory path to search for log files")
    search_path = input("(Press Enter for current directory): ").strip()
    
    if not search_path:
        search_path = os.getcwd()
    
    # Validate search path
    if not os.path.exists(search_path):
        print(f"❌ Error: Path '{search_path}' does not exist!")
        sys.exit(1)
    
    if not os.path.isdir(search_path):
        print(f"❌ Error: '{search_path}' is not a directory!")
        sys.exit(1)
    
    # Get keyword from user
    keyword = input("\nEnter the keyword or regex pattern to search for: ").strip()
    
    if not keyword:
        print("❌ Error: Search term cannot be empty!")
        sys.exit(1)
    
    # Ask if user wants to use regex
    print("\nSearch options:")
    print("  1. Literal string search (default)")
    print("  2. Regex pattern search (supports | for OR, .* for wildcards, etc.)")
    search_mode = input("\nSelect mode (1 or 2, press Enter for literal): ").strip()
    
    use_regex = (search_mode == '2')
    
    if use_regex:
        print("\n💡 Regex tips:")
        print("   - Use | for OR:  health|readiness|error  (NOT \\|)")
        print("   - Use .* for wildcard:  error.*connection")
        print("   - Use ^ for line start:  ^ERROR")
        print("   - Use $ for line end:  timeout$")
        
        # Warn about common mistakes
        if '\\|' in keyword:
            print("\n⚠️  WARNING: Your pattern contains '\\|' (escaped pipe)")
            print("   In Python regex, use | for OR, not \\|")
            print(f"   Did you mean: {keyword.replace(chr(92)+'|', '|')}?")
            fix = input("\n   Auto-fix this? (y/n): ").strip().lower()
            if fix == 'y' or fix == 'yes':
                keyword = keyword.replace('\\|', '|')
                print(f"   ✅ Fixed pattern: {keyword}")
    
    # Create scanner and search
    scanner = LogKeywordScanner(search_path)
    results = scanner.search_all_logs(keyword, use_regex=use_regex)
    
    # Ask if user wants to export results
    if results:
        export = input("\n💾 Do you want to export results to a file? (y/n): ").strip().lower()
        
        if export == 'y' or export == 'yes':
            output_file = input("Enter output filename (default: search_results.txt): ").strip()
            if not output_file:
                output_file = 'search_results.txt'
            
            scanner.export_results(results, output_file)
    
    print("\n✅ Search complete!\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Search interrupted by user!")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        sys.exit(1)
