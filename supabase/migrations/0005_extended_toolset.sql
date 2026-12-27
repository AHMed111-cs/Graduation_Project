-- Extended tool set: recon (httpx, dnsx, naabu), web (ffuf, whatweb, dalfox, arjun),
-- TLS/services (testssl, ssh-audit, snmp-check), DAST (zap-baseline),
-- and intrusive, Team-Lead-gated tools (sqlmap, hydra, netexec).
alter table public.scan_jobs drop constraint scan_jobs_tool_check;
alter table public.scan_jobs add constraint scan_jobs_tool_check
  check (tool = any (array[
    'nmap', 'subfinder', 'gobuster', 'enum4linux-ng', 'ftp-scan', 'nuclei', 'nikto', 'xss-probe',
    'httpx', 'dnsx', 'naabu',
    'ffuf', 'whatweb', 'dalfox', 'arjun',
    'testssl', 'ssh-audit', 'snmp-check',
    'zap-baseline',
    'sqlmap', 'hydra', 'netexec'
  ]));
