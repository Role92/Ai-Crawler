import React, { useState, useEffect, useRef, useMemo, lazy, Suspense } from 'react';

// Manager tabs are code-split: only the active view's chunk is fetched, keeping
// the initial scanner load small.
const TelegramManager = lazy(() => import('./TelegramManager'));
const TelegramMonitor = lazy(() => import('./TelegramMonitor'));
const NucleiScanner = lazy(() => import('./NucleiScanner'));
const DatabaseQuery = lazy(() => import('./DatabaseQuery'));
const SMBScanner = lazy(() => import('./SMBScanner'));
const APIKeyManager = lazy(() => import('./APIKeyManager'));
const PasswordHashManager = lazy(() => import('./PasswordHashManager'));
const LogViewer = lazy(() => import('./LogViewer'));

const PlayIcon = () => <span>▶</span>;
const StopIcon = () => <span>■</span>;
const DownloadIcon = () => <span>⬇</span>;
const SearchIcon = () => <span>🔍</span>;
const CameraIcon = () => <span>📷</span>;
const GlobeIcon = () => <span>🌐</span>;
const LockIcon = () => <span>🔒</span>;
const FolderIcon = () => <span>📁</span>;
const AlertIcon = () => <span>⚠</span>;
const DatabaseIcon = () => <span>💾</span>;
const KeyIcon = () => <span>🔑</span>;
const UploadIcon = () => <span>📤</span>;
const ArchiveIcon = () => <span>📦</span>;
const FileIcon = () => <span>📄</span>;

const NAV_ITEMS = [
  { id: 'scanner', label: 'Scanner', icon: '🌐' },
  { id: 'vulns', label: 'Vulns', icon: '🎯' },
  { id: 'loot', label: 'Loot', icon: '💎' },
  { id: 'nuclei', label: 'Nuclei', icon: '☢️' },
  { id: 'smb', label: 'SMB', icon: '🗂️' },
  { id: 'telegram', label: 'Telegram', icon: '📱' },
  { id: 'database', label: 'Database', icon: '💾' },
  { id: 'logs', label: 'Logs', icon: '📋' },
];

const CredentialsView = () => {
  const [credData, setCredData] = React.useState(null);
  const [expandedFile, setExpandedFile] = React.useState(null);
  const [loading, setLoading] = React.useState(true);
  const [scanUrl, setScanUrl] = React.useState('');
  const [scanning, setScanning] = React.useState(false);
  const [scanResult, setScanResult] = React.useState(null);

  const loadCredData = () => {
    fetch('/api/credentials')
      .then(r => r.json())
      .then(d => { setCredData(d); setLoading(false); })
      .catch(() => setLoading(false));
  };

  React.useEffect(() => { loadCredData(); }, []);

  const scanSingleUrl = async () => {
    if (!scanUrl.trim()) return;
    setScanning(true);
    setScanResult(null);
    try {
      const r = await fetch('/api/credentials/scan-url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: scanUrl.trim() }),
      });
      const data = await r.json();
      setScanResult(data);
      if (data.success) loadCredData();
    } catch {
      setScanResult({ success: false, error: 'Network error' });
    } finally {
      setScanning(false);
    }
  };

  const exportList = (kind) => {
    const a = document.createElement('a');
    a.href = `/api/credentials/export?kind=${kind}`;
    a.download = `${kind}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
  };

  if (loading) return (
    <div className="flex items-center justify-center h-64 text-slate-400">Loading…</div>
  );

  const creds = credData?.credentials || [];
  const configFiles = credData?.config_files || [];

  return (
    <div className="page">
      <div className="w-full">
        <div className="mb-6 flex items-start justify-between flex-wrap gap-3">
          <div>
            <h1 className="page-title">Credentials &amp; Config Files</h1>
            <p className="page-subtitle">Credentials and full content of config files intercepted during scans</p>
          </div>
          <div className="flex gap-2">
            <button onClick={() => exportList('usernames')} className="btn-outline btn-sm" title="Download all found usernames, one per line">
              <UploadIcon /> Export Userlist
            </button>
            <button onClick={() => exportList('passwords')} className="btn-outline btn-sm" title="Download all found passwords, one per line">
              <UploadIcon /> Export Passwordlist
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8">
          {[
            { label: 'Credentials Found', value: creds.length, color: 'text-green-400' },
            { label: 'Config Files Saved', value: configFiles.length, color: 'text-cyan-400' },
            { label: 'Files with Secrets', value: configFiles.filter(f => f.has_secrets).length, color: 'text-red-400' },
            { label: 'Unique Hosts', value: new Set(configFiles.map(f => f.source_host)).size, color: 'text-purple-400' },
          ].map(c => (
            <div key={c.label} className="bg-slate-800 rounded-xl p-4 border border-slate-700">
              <div className={`text-3xl font-bold ${c.color}`}>{c.value}</div>
              <div className="text-slate-400 text-sm mt-1">{c.label}</div>
            </div>
          ))}
        </div>

        {/* URL Scanner */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-xl p-5 mb-8">
          <h2 className="text-lg font-bold text-white mb-3">🔎 Scan URL for Credentials</h2>
          <div className="flex gap-3">
            <input
              type="text"
              value={scanUrl}
              onChange={e => setScanUrl(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && scanSingleUrl()}
              placeholder="https://example.com/.env"
              className="flex-1 bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white font-mono text-sm focus:outline-none focus:border-purple-500"
            />
            <button
              onClick={scanSingleUrl}
              disabled={scanning || !scanUrl.trim()}
              className="px-5 py-2 bg-purple-600 hover:bg-purple-700 disabled:bg-slate-600 text-white rounded-lg font-semibold transition shrink-0"
            >
              {scanning ? '⏳ Scanning…' : 'Scan'}
            </button>
          </div>
          {scanResult && (
            <div className="mt-4">
              {!scanResult.success ? (
                <div className="text-red-400 text-sm">Error: {scanResult.error}</div>
              ) : (
                <div className="space-y-2">
                  <div className="text-xs text-slate-400">
                    HTTP {scanResult.status_code} · {scanResult.content_length} bytes · {scanResult.url}
                  </div>
                  {scanResult.secrets?.findings?.length > 0 ? (
                    <div>
                      <div className="text-sm font-semibold text-red-400 mb-2">
                        ⚠️ {scanResult.secrets.total_secrets} secrets found – saved to Config Files
                      </div>
                      {scanResult.ingested && (scanResult.ingested.api_keys > 0 || scanResult.ingested.hashes > 0 || scanResult.ingested.telegram > 0) && (
                        <div className="mb-2 flex flex-wrap gap-2 text-xs">
                          {scanResult.ingested.api_keys > 0 && (
                            <span className="badge-success">→ {scanResult.ingested.api_keys} API key(s) sent to API Keys tab &amp; validated</span>
                          )}
                          {scanResult.ingested.hashes > 0 && (
                            <span className="badge-info">→ {scanResult.ingested.hashes} hash(es) → Hashes</span>
                          )}
                          {scanResult.ingested.telegram > 0 && (
                            <span className="badge-info">→ {scanResult.ingested.telegram} Telegram token(s)</span>
                          )}
                        </div>
                      )}
                      <div className="space-y-1">
                        {scanResult.secrets.findings.map((s, i) => (
                          <div key={i} className="bg-red-900/20 border border-red-600/30 rounded px-3 py-1.5 text-xs flex gap-2">
                            <span className="text-red-400 font-bold shrink-0">[{s.severity}]</span>
                            <span className="text-orange-300 font-mono shrink-0">{s.type}</span>
                            <span className="text-slate-300 font-mono break-all">{s.value}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <div className="text-slate-400 text-sm">No secrets found.</div>
                  )}
                  <details className="mt-2">
                    <summary className="text-xs text-slate-500 cursor-pointer hover:text-slate-300">Show raw content</summary>
                    <pre className="mt-2 bg-slate-950 border border-slate-700 rounded p-3 text-xs text-green-300 font-mono overflow-x-auto max-h-64 overflow-y-auto whitespace-pre-wrap break-all">
                      {scanResult.content_preview}
                    </pre>
                  </details>
                </div>
              )}
            </div>
          )}
        </div>

        {creds.length > 0 && (
          <div className="mb-8">
            <h2 className="text-xl font-bold text-green-400 mb-4 flex items-center gap-2">
              🔑 Default Credentials ({creds.length})
            </h2>
            <div className="space-y-3">
              {creds.map((c, i) => (
                <div key={i} className="bg-green-950/30 border border-green-500/40 rounded-xl p-4">
                  <div className="flex items-start justify-between flex-wrap gap-2">
                    <div>
                      <a href={c.url} target="_blank" rel="noopener noreferrer"
                         className="text-blue-400 hover:text-blue-300 font-mono text-sm">{c.url}</a>
                      <div className="text-slate-400 text-xs mt-1">{c.server} · {c.title}</div>
                    </div>
                    <span className="bg-green-600/40 text-green-200 px-3 py-1 rounded-full text-xs font-bold border border-green-500/50">
                      ✅ Access Confirmed
                    </span>
                  </div>
                  <div className="mt-3 grid grid-cols-2 md:grid-cols-4 gap-3 text-sm">
                    {[['Username', c.credentials?.username], ['Password', c.credentials?.password], ['Type', c.credentials?.credential_type]].map(
                      ([label, val]) => val ? (
                        <div key={label} className="bg-slate-800/60 rounded p-2">
                          <div className="text-slate-500 text-xs">{label}</div>
                          <div className="text-white font-mono mt-0.5">{val}</div>
                        </div>
                      ) : null
                    )}
                    {c.credentials?.login_url && (
                      <div className="bg-slate-800/60 rounded p-2">
                        <div className="text-slate-500 text-xs">Login URL</div>
                        <a href={c.credentials.login_url} target="_blank" rel="noopener noreferrer"
                           className="text-blue-400 hover:text-blue-300 font-mono text-xs break-all mt-0.5 block">
                          {c.credentials.login_url}
                        </a>
                      </div>
                    )}
                  </div>
                  {c.found_at && <div className="text-slate-600 text-xs mt-2">{new Date(c.found_at).toLocaleString()}</div>}
                </div>
              ))}
            </div>
          </div>
        )}

        <div>
          <h2 className="text-xl font-bold text-cyan-400 mb-4">📄 Intercepted Config Files ({configFiles.length})</h2>
          {configFiles.length === 0 ? (
            <div className="text-center py-12 text-slate-500">
              <div className="text-4xl mb-3">📂</div>
              <div>No config files captured yet.</div>
              <div className="text-sm mt-1">Files categorised as config, credentials, or backup are saved automatically during scans.</div>
            </div>
          ) : (
            <div className="space-y-3">
              {configFiles.map((f, i) => (
                <div key={i} className={`rounded-xl border ${f.has_secrets ? 'bg-red-950/20 border-red-500/40' : 'bg-slate-800/60 border-slate-700'}`}>
                  <div className="p-4 cursor-pointer flex items-start justify-between gap-2 flex-wrap"
                       onClick={() => setExpandedFile(expandedFile === i ? null : i)}>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className={`px-2 py-0.5 rounded text-xs font-bold border ${
                          f.category === 'credentials' ? 'bg-red-600/30 text-red-300 border-red-500/40' :
                          f.category === 'backup'      ? 'bg-orange-600/30 text-orange-300 border-orange-500/40' :
                                                         'bg-cyan-600/30 text-cyan-300 border-cyan-500/40'
                        }`}>{f.category}</span>
                        <span className="text-white font-mono text-sm font-semibold truncate">{f.filename}</span>
                        {f.has_secrets && (
                          <span className="bg-red-600/30 text-red-300 px-2 py-0.5 rounded text-xs border border-red-500/40 font-bold">
                            ⚠️ {f.secrets?.total_secrets || '?'} secrets
                          </span>
                        )}
                      </div>
                      <a href={f.url} target="_blank" rel="noopener noreferrer"
                         className="text-blue-400 hover:text-blue-300 text-xs font-mono mt-1 block truncate"
                         onClick={e => e.stopPropagation()}>{f.url}</a>
                      <div className="text-slate-500 text-xs mt-0.5">
                        {f.source_host} · {f.size_bytes ? `${(f.size_bytes / 1024).toFixed(1)} KB` : '?'} · {f.created_at ? new Date(f.created_at).toLocaleString() : ''}
                      </div>
                    </div>
                    <span className="text-slate-400 text-xs shrink-0 mt-1">{expandedFile === i ? '▲ hide' : '▼ show'}</span>
                  </div>

                  {expandedFile === i && (
                    <div className="border-t border-slate-700 px-4 pb-4">
                      {f.has_secrets && f.secrets?.findings?.length > 0 && (
                        <div className="mt-3 mb-3 space-y-1">
                          <div className="text-xs text-red-400 font-semibold uppercase tracking-wide mb-1">Secrets found</div>
                          {f.secrets.findings.map((s, si) => (
                            <div key={si} className="bg-red-900/20 border border-red-600/30 rounded px-3 py-1.5 text-xs flex gap-2">
                              <span className="text-red-400 font-bold shrink-0">[{s.severity}]</span>
                              <span className="text-orange-300 font-mono shrink-0">{s.type}</span>
                              <span className="text-slate-300 font-mono break-all">{s.value}</span>
                            </div>
                          ))}
                        </div>
                      )}
                      <div className="mt-2">
                        <div className="text-xs text-slate-500 font-semibold uppercase tracking-wide mb-1">Raw content</div>
                        <pre className="bg-slate-950 border border-slate-700 rounded p-3 text-xs text-green-300 font-mono overflow-x-auto max-h-96 overflow-y-auto whitespace-pre-wrap break-all">
                          {f.content || '(content not saved)'}
                        </pre>
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

const DeepWebScanner = () => {
  const [currentView, setCurrentView] = useState('scanner');
  const [lootTab, setLootTab] = useState('credentials');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [results, setResults] = useState([]);
  const [stats, setStats] = useState({
    totalScanned: 0,
    webserversFound: 0,
    directoryListings: 0,
    interestingFindings: 0,
    currentIpRange: null,
    currentIp: null
  });
  // Scanner health: { stalled, secondsSinceActivity, note }. Lets the UI flag a
  // hung scanner immediately so it can be restarted, instead of silently freezing.
  const [scanHealth, setScanHealth] = useState({ stalled: false, secondsSinceActivity: null, note: null });
  const DEFAULT_CONFIG = {
    targetMode: 'file',            // 'file' | 'range' | 'single'
    ipRange: '',
    singleIps: '',
    inputFile: '/app/input/ip_ranges.txt',
    ports: '80, 443, 8080, 8443, 8000, 3000, 5000, 9000, 81, 8888, 7000, 7070, 8081, 8181, 5001, 8880, 9080, 9090, 4433, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090, 8091, 3001, 3030, 4000, 4200, 4443, 5050, 5500, 6000, 6080, 9443',
    threads: 1400,
    vulnChecks: null,              // null = run all checks; array = selected subset
  };

  const loadSavedConfig = () => {
    try {
      const saved = localStorage.getItem('scannerConfig');
      if (saved) {
        const parsed = JSON.parse(saved);
        // Migrate legacy fields (useFile / testCredentials) to targetMode.
        if (parsed.targetMode === undefined) {
          parsed.targetMode = parsed.useFile === false ? 'range' : 'file';
        }
        delete parsed.useFile;
        delete parsed.testCredentials;
        return { ...DEFAULT_CONFIG, ...parsed };
      }
    } catch {}
    return DEFAULT_CONFIG;
  };

  const [config, setConfig] = useState(loadSavedConfig);

  const updateConfig = (updates) => {
    setConfig(prev => {
      const next = { ...prev, ...updates };
      try { localStorage.setItem('scannerConfig', JSON.stringify(next)); } catch {}
      return next;
    });
  };
  const [filterText, setFilterText] = useState('');
  const [selectedResult, setSelectedResult] = useState(null);
  const [lightbox, setLightbox] = useState(null);   // base64 screenshot for fullscreen view
  const [vulnPanelOpen, setVulnPanelOpen] = useState(false);  // collapsed by default
  const [activeFilters, setActiveFilters] = useState({
    all: true,
    openDirectory: false,
    login: false,
    sensitiveFiles: false,
    vulnerabilities: false
  });
  // Available active vuln checks (loaded from backend) for the scan config.
  const [vulnCheckOptions, setVulnCheckOptions] = useState([]);
  const ws = useRef(null);
  // Signature of the last applied stats so polling/WS only re-render on change.
  const lastStatsSig = useRef('');

  const applyStats = (stats) => {
    if (!stats) return;
    const sig = JSON.stringify(stats);
    if (sig === lastStatsSig.current) return;
    lastStatsSig.current = sig;
    setStats({
      totalScanned: stats.total_scanned || 0,
      webserversFound: stats.webservers_found || 0,
      directoryListings: stats.directory_listings || 0,
      interestingFindings: stats.interesting_findings || 0,
      currentIpRange: stats.current_ip_range || null,
      currentIp: stats.current_ip || null,
    });
  };

  const applyHealth = (health, running) => {
    if (!running) {
      setScanHealth({ stalled: false, secondsSinceActivity: null, note: null });
      return;
    }
    if (!health) return;
    setScanHealth(prev => ({
      stalled: !!health.stalled,
      secondsSinceActivity: health.seconds_since_activity ?? null,
      // Keep any recent watchdog note pushed over the websocket.
      note: prev.note,
    }));
  };

  useEffect(() => {
    // Fetch initial scan status and findings from database
    const fetchScanStatus = async () => {
      try {
        const response = await fetch('/api/scan/status');
        if (response.ok) {
          const data = await response.json();
          setScanning(data.running);
          applyStats(data.stats);
          applyHealth(data.health, data.running);
        }
      } catch (error) {
        console.error('Failed to fetch scan status:', error);
      }
    };

    const fetchResults = async () => {
      try {
        // Limit scanner view to last 100 findings
        const response = await fetch('/api/results?limit=100');
        if (response.ok) {
          const data = await response.json();
          if (data.results && data.results.length > 0) {
            // Add unique IDs to results for React keys
            const resultsWithIds = data.results.map(result => ({
              ...result,
              id: result.id || Date.now() + Math.random()
            }));
            setResults(resultsWithIds);
            console.log(`Loaded ${data.results.length} findings from database (limited to 100)`);
          }
        }
      } catch (error) {
        console.error('Failed to fetch results:', error);
      }
    };

    fetchScanStatus();
    fetchResults();

    const connectWebSocket = () => {
      // Same-origin so it routes through nginx (prod) / Vite proxy (dev) and
      // upgrades to wss:// automatically under HTTPS.
      const wsProto = window.location.protocol === 'https:' ? 'wss' : 'ws';
      const wsUrl = `${wsProto}://${window.location.host}/ws`;
      ws.current = new WebSocket(wsUrl);

      ws.current.onopen = () => {
        console.log('WebSocket connected');
      };

      ws.current.onmessage = (event) => {
        const data = JSON.parse(event.data);
        
        if (data.type === 'stats') {
          applyStats(data.data);
        } else if (data.type === 'result') {
          setResults(prev => [{
            ...data.data,
            id: Date.now() + Math.random()
          }, ...prev]);
        } else if (data.type === 'scanner_health') {
          // Watchdog detected a stall and is restarting the scanner.
          setScanHealth(prev => ({
            ...prev,
            stalled: true,
            note: data.data?.reason || 'Scanner stalled — watchdog restarting',
          }));
        }
      };

      ws.current.onerror = (error) => {
        console.error('WebSocket error:', error);
      };

      ws.current.onclose = () => {
        console.log('WebSocket disconnected, reconnecting...');
        setTimeout(connectWebSocket, 3000);
      };
    };

    connectWebSocket();

    // Poll for status updates every 2 seconds as fallback (WebSocket may not always work)
    const pollInterval = setInterval(async () => {
      try {
        const response = await fetch('/api/scan/status');
        if (response.ok) {
          const data = await response.json();
          setScanning(data.running);
          applyStats(data.stats);
          applyHealth(data.health, data.running);
        }
      } catch (error) {
        // Silently ignore polling errors
      }
    }, 2000);

    return () => {
      if (ws.current) {
        ws.current.close();
      }
      clearInterval(pollInterval);
    };
  }, []);

  const startScan = async () => {
    try {
      const response = await fetch('/api/scan/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ip_range: config.targetMode === 'range' ? config.ipRange : null,
          single_ips: config.targetMode === 'single' ? config.singleIps : null,
          input_file: config.targetMode === 'file' ? config.inputFile : null,
          ports: config.ports.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p)),
          threads: config.threads,
          // null = all checks; otherwise the selected subset (possibly empty = none)
          vuln_checks: config.vulnChecks
        })
      });

      if (response.ok) {
        setScanning(true);
        setResults([]);
        setStats({
          totalScanned: 0,
          webserversFound: 0,
          directoryListings: 0,
          interestingFindings: 0,
          currentIpRange: null,
          currentIp: null
        });
      }
    } catch (error) {
      console.error('Failed to start scan:', error);
      alert('Failed to start scan. Make sure backend is running on localhost:8000');
    }
  };

  const stopScan = async () => {
    try {
      await fetch('/api/scan/stop', { method: 'POST' });
      setScanning(false);
    } catch (error) {
      console.error('Failed to stop scan:', error);
    }
  };

  // Vuln-check selection helpers. config.vulnChecks: null = all enabled.
  const allVulnIds = vulnCheckOptions.map(c => c.id);
  const enabledVulnIds = config.vulnChecks === null ? allVulnIds : config.vulnChecks;
  const isVulnEnabled = (id) => config.vulnChecks === null || config.vulnChecks.includes(id);
  const toggleVulnCheck = (id) => {
    const current = config.vulnChecks === null ? [...allVulnIds] : [...config.vulnChecks];
    const next = current.includes(id) ? current.filter(x => x !== id) : [...current, id];
    // If everything is selected, store null (means "all") so new checks are opt-in by default.
    updateConfig({ vulnChecks: next.length === allVulnIds.length ? null : next });
  };
  const setAllVulnChecks = (on) => updateConfig({ vulnChecks: on ? null : [] });

  useEffect(() => {
    fetch('/api/vuln-checks')
      .then(r => r.json())
      .then(d => setVulnCheckOptions(d.checks || []))
      .catch(() => {});
  }, []);

  const exportResults = (format) => {
    const data = format === 'json' 
      ? JSON.stringify(results, null, 2)
      : results.map(r => `${r.url},${r.title},${r.server},${r.is_directory_listing},${r.findings_count || 0}`).join('\n');

    const blob = new Blob([data], { type: 'text/plain' });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `scan-results-${Date.now()}.${format}`;
    a.click();
  };

  const getCategoryIcon = (category) => {
    const icons = {
      config: <DatabaseIcon />,
      credentials: <KeyIcon />,
      upload: <UploadIcon />,
      backup: <ArchiveIcon />,
      sensitive: <AlertIcon />,
      malicious: <AlertIcon />,
      source_code: <FileIcon />
    };
    return icons[category] || <FileIcon />;
  };

  const getCategoryColor = (category) => {
    const colors = {
      config: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
      credentials: 'bg-red-500/20 text-red-400 border-red-500/30',
      upload: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
      backup: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
      sensitive: 'bg-purple-500/20 text-purple-400 border-purple-500/30',
      malicious: 'bg-red-600/30 text-red-300 border-red-600/50',
      source_code: 'bg-cyan-500/20 text-cyan-400 border-cyan-500/30'
    };
    return colors[category] || 'bg-gray-500/20 text-gray-400 border-gray-500/30';
  };

  const filteredResults = useMemo(() => {
    const q = filterText.toLowerCase();
    return results.filter(r => {
      const matchesText = r.url.toLowerCase().includes(q) ||
        r.title.toLowerCase().includes(q);

      if (!matchesText) return false;

      if (activeFilters.all) return true;

      if (activeFilters.openDirectory && r.is_directory_listing) return true;
      if (activeFilters.login && r.has_login) return true;
      if (activeFilters.sensitiveFiles && r.findings_count > 0) return true;
      if (activeFilters.vulnerabilities && (
        (r.vulnerabilities && r.vulnerabilities.length > 0) ||
        (r.active_probe_findings && r.active_probe_findings.length > 0)
      )) return true;

      return false;
    });
  }, [results, filterText, activeFilters]);

  const toggleFilter = (filterName) => {
    if (filterName === 'all') {
      setActiveFilters({
        all: true,
        openDirectory: false,
        login: false,
        sensitiveFiles: false,
        vulnerabilities: false
      });
    } else {
      setActiveFilters({
        ...activeFilters,
        all: false,
        [filterName]: !activeFilters[filterName]
      });
    }
  };

  const categoryCounts = useMemo(() => ({
    all: results.length,
    openDirectory: results.filter(r => r.is_directory_listing).length,
    login: results.filter(r => r.has_login).length,
    sensitiveFiles: results.filter(r => r.findings_count > 0).length,
    vulnerabilities: results.filter(r =>
      (r.vulnerabilities && r.vulnerabilities.length > 0) ||
      (r.active_probe_findings && r.active_probe_findings.length > 0)
    ).length
  }), [results]);

  const renderVulnsView = () => {
    const confirmedResults = results.filter(r =>
      r.active_probe_findings && r.active_probe_findings.some(f => f.confirmed)
    );
    const likelyResults = results.filter(r =>
      (r.active_probe_findings && r.active_probe_findings.some(f => !f.confirmed)) &&
      !(r.active_probe_findings && r.active_probe_findings.some(f => f.confirmed))
    );
    const cveOnlyResults = results.filter(r =>
      r.vulnerabilities && r.vulnerabilities.length > 0 &&
      !(r.active_probe_findings && r.active_probe_findings.length > 0)
    );

    const totalConfirmed = results.flatMap(r => (r.active_probe_findings || []).filter(f => f.confirmed)).length;
    const totalLikely   = results.flatMap(r => (r.active_probe_findings || []).filter(f => !f.confirmed)).length;
    const totalCveHits  = results.flatMap(r => r.vulnerabilities || []).length;
    const totalHosts    = confirmedResults.length + likelyResults.length + cveOnlyResults.length;

    const VulnCard = ({ result }) => {
      const confirmed = (result.active_probe_findings || []).filter(f => f.confirmed);
      const likely    = (result.active_probe_findings || []).filter(f => !f.confirmed);
      const cves      = result.vulnerabilities || [];
      const isCrit    = [...confirmed, ...likely, ...cves].some(f => f.severity === 'CRITICAL');
      return (
        <div className={`rounded-xl border p-5 ${isCrit ? 'bg-red-950/30 border-red-500/40' : 'bg-orange-950/20 border-orange-500/30'}`}>
          <div className="flex items-start justify-between mb-3 flex-wrap gap-2">
            <div>
              <a href={result.url} target="_blank" rel="noopener noreferrer"
                 className="text-blue-400 hover:text-blue-300 font-mono text-sm font-semibold">{result.url}</a>
              <div className="text-slate-400 text-xs mt-0.5">{result.server} · {result.title}</div>
            </div>
            <div className="flex gap-2 flex-wrap">
              {confirmed.length > 0 && <span className="bg-red-600/40 text-red-200 px-3 py-1 rounded-full text-xs font-bold border border-red-500/50">✅ {confirmed.length} Confirmed</span>}
              {likely.length > 0    && <span className="bg-orange-600/30 text-orange-200 px-3 py-1 rounded-full text-xs font-bold border border-orange-500/40">⚠️ {likely.length} Likely</span>}
              {cves.length > 0      && <span className="bg-purple-600/30 text-purple-200 px-3 py-1 rounded-full text-xs font-bold border border-purple-500/40">🔍 {cves.length} CVE</span>}
            </div>
          </div>
          {confirmed.length > 0 && (
            <div className="mb-3 space-y-1">
              {confirmed.map((f, i) => (
                <div key={i} className="bg-red-900/30 border border-red-600/40 rounded px-3 py-2 text-xs flex items-start gap-2">
                  <span className="text-red-400 font-bold shrink-0">[{f.severity}]</span>
                  <span className="text-yellow-300 font-mono shrink-0">{f.cve}</span>
                  <span className="text-slate-300 flex-1">– {f.description}</span>
                  {f.probe_url && <a href={f.probe_url} target="_blank" rel="noopener noreferrer" className="text-blue-400 hover:text-blue-300 shrink-0">[proof]</a>}
                </div>
              ))}
            </div>
          )}
          {likely.length > 0 && (
            <div className="mb-3 space-y-1">
              {likely.map((f, i) => (
                <div key={i} className="bg-orange-900/20 border border-orange-600/30 rounded px-3 py-2 text-xs flex items-start gap-2">
                  <span className="text-orange-400 font-bold shrink-0">[{f.severity}]</span>
                  <span className="text-yellow-300 font-mono shrink-0">{f.cve}</span>
                  <span className="text-slate-300">– {f.description}</span>
                </div>
              ))}
            </div>
          )}
          {cves.length > 0 && (
            <div className="space-y-1">
              {cves.map((v, i) => (
                <div key={i} className="bg-purple-900/20 border border-purple-600/30 rounded px-3 py-2 text-xs flex items-start gap-2">
                  <span className="text-purple-400 font-bold shrink-0">[{v.severity}]</span>
                  <span className="text-yellow-300 font-mono shrink-0">{v.cve}</span>
                  <span className="text-slate-300">– {v.description}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      );
    };

    return (
      <div className="page">
        <div className="w-full">
          <div className="mb-6">
            <h1 className="page-title">Vulnerability Findings</h1>
            <p className="page-subtitle">Active probe results and CVE version matches from the current scan</p>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-10">
            {[
              { label: 'Affected Hosts', value: totalHosts, color: 'text-red-400' },
              { label: 'Confirmed Exploitable', value: totalConfirmed, color: 'text-red-500' },
              { label: 'Likely Vulnerable', value: totalLikely, color: 'text-orange-400' },
              { label: 'CVE Version Matches', value: totalCveHits, color: 'text-purple-400' },
            ].map(card => (
              <div key={card.label} className="bg-slate-800 rounded-xl p-4 border border-slate-700">
                <div className={`text-3xl font-bold ${card.color}`}>{card.value}</div>
                <div className="text-slate-400 text-sm mt-1">{card.label}</div>
              </div>
            ))}
          </div>

          {totalHosts === 0 ? (
            <div className="text-center py-20 text-slate-500">
              <div className="text-5xl mb-4">🛡️</div>
              <div className="text-xl">No vulnerability findings yet.</div>
              <div className="text-sm mt-2">Start a scan – active probes run automatically on each discovered host.</div>
            </div>
          ) : (
            <div className="space-y-10">
              {confirmedResults.length > 0 && (
                <section>
                  <h2 className="text-lg font-bold text-red-400 uppercase tracking-widest mb-4 flex items-center gap-2">
                    <span>✅ Confirmed Exploitable</span>
                    <span className="bg-red-600/30 text-red-200 px-2 py-0.5 rounded-full text-xs normal-case border border-red-500/40">{confirmedResults.length} host{confirmedResults.length !== 1 ? 's' : ''}</span>
                  </h2>
                  <div className="space-y-4">
                    {confirmedResults.map((r, i) => <VulnCard key={i} result={r} />)}
                  </div>
                </section>
              )}

              {likelyResults.length > 0 && (
                <section>
                  <h2 className="text-lg font-bold text-orange-400 uppercase tracking-widest mb-4 flex items-center gap-2">
                    <span>⚠️ Likely Vulnerable</span>
                    <span className="bg-orange-600/30 text-orange-200 px-2 py-0.5 rounded-full text-xs normal-case border border-orange-500/40">{likelyResults.length} host{likelyResults.length !== 1 ? 's' : ''}</span>
                  </h2>
                  <div className="space-y-4">
                    {likelyResults.map((r, i) => <VulnCard key={i} result={r} />)}
                  </div>
                </section>
              )}

              {cveOnlyResults.length > 0 && (
                <section>
                  <h2 className="text-lg font-bold text-purple-400 uppercase tracking-widest mb-4 flex items-center gap-2">
                    <span>🔍 CVE Version Matches</span>
                    <span className="bg-purple-600/30 text-purple-200 px-2 py-0.5 rounded-full text-xs normal-case border border-purple-500/40">{cveOnlyResults.length} host{cveOnlyResults.length !== 1 ? 's' : ''}</span>
                  </h2>
                  <div className="space-y-4">
                    {cveOnlyResults.map((r, i) => <VulnCard key={i} result={r} />)}
                  </div>
                </section>
              )}
            </div>
          )}
        </div>
      </div>
    );
  };

  // Render view based on navigation - without unmounting components
  const LOOT_TABS = [
    { id: 'credentials', label: '🔐 Credentials', el: () => <CredentialsView /> },
    { id: 'apikeys', label: '🔑 API Keys', el: () => <APIKeyManager /> },
    { id: 'hashes', label: '#️⃣ Hashes', el: () => <PasswordHashManager /> },
    { id: 'telegram', label: '📱 Telegram Tokens', el: () => <TelegramManager /> },
  ];

  const renderLootView = () => {
    const active = LOOT_TABS.find(t => t.id === lootTab) || LOOT_TABS[0];
    return (
      <div>
        <div className="px-6 lg:px-8 pt-6 max-w-7xl mx-auto w-full">
          <h1 className="page-title">Loot</h1>
          <p className="page-subtitle mb-3">All harvested secrets in one place — credentials, API keys, password hashes, and Telegram bot tokens.</p>
          <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
            {LOOT_TABS.map(t => (
              <button key={t.id} onClick={() => setLootTab(t.id)}
                className={lootTab === t.id ? 'chip-on' : 'chip-off'}>
                {t.label}
              </button>
            ))}
          </div>
        </div>
        {active.el()}
      </div>
    );
  };

  const renderContent = () => {
    switch (currentView) {
      case 'vulns':
        return renderVulnsView();
      case 'loot':
        return renderLootView();
      case 'nuclei':
        return <NucleiScanner />;
      case 'telegram':
        return <TelegramMonitor />;
      case 'database':
        return <DatabaseQuery />;
      case 'smb':
        return <SMBScanner />;
      case 'logs':
        return <LogViewer />;
      default:
        return renderScannerView();
    }
  };

  const renderScannerView = () => (
    <div className="page">
      <div className="mb-6">
        <h1 className="page-title">Scanner</h1>
        <p className="page-subtitle">Directory-listing discovery, sensitive-file & secret detection. Showing last 100 findings — use Database for full access.</p>
      </div>

        {scanning && stats.currentIpRange && (
          <div className="card card-pad mb-6 ring-1 ring-indigo-500/30">
            <div className="flex items-center gap-3">
              <span className="relative flex h-3 w-3">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-indigo-400 opacity-75"></span>
                <span className="relative inline-flex rounded-full h-3 w-3 bg-indigo-500"></span>
              </span>
              <div className="flex-1">
                <div className="stat-label">Currently scanning</div>
                <div className="mono font-bold text-indigo-300">{stats.currentIpRange}</div>
                {stats.currentIp && (
                  <div className="text-xs text-slate-400 mt-1">
                    Current IP: <span className="text-indigo-400 mono">{stats.currentIp}</span>
                  </div>
                )}
              </div>
            </div>
            {scanHealth.stalled && (
              <div className="mt-3 rounded-md bg-amber-500/10 ring-1 ring-amber-500/40 px-3 py-2">
                <div className="text-amber-300 text-sm font-semibold">
                  ⚠ Scanner stalled — no progress
                  {scanHealth.secondsSinceActivity != null
                    ? ` for ${Math.round(scanHealth.secondsSinceActivity)}s`
                    : ''}
                </div>
                <div className="text-xs text-amber-200/80 mt-1">
                  {scanHealth.note || 'The watchdog will auto-restart it, or you can Stop and start a new scan.'}
                </div>
              </div>
            )}
          </div>
        )}

        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
          <div className="stat-card">
            <span className="stat-label">IPs Scanned</span>
            <span className="stat-value">{stats.totalScanned.toLocaleString()}</span>
          </div>
          <div className="stat-card">
            <span className="stat-label">Sites Found</span>
            <span className="stat-value text-indigo-300">{stats.webserversFound}</span>
          </div>
          <div className="stat-card">
            <span className="stat-label">Open Directories</span>
            <span className="stat-value text-amber-300">{stats.directoryListings}</span>
          </div>
          <div className="stat-card">
            <span className="stat-label">Sensitive Files</span>
            <span className="stat-value text-rose-300">{stats.interestingFindings}</span>
          </div>
        </div>

        <div className="card card-pad mb-6">
          <h2 className="section-title mb-4">Scan Configuration</h2>

          {/* Target mode selector */}
          <div className="mb-4">
            <label className="label">Target source</label>
            <div className="inline-flex rounded-xl border border-slate-700 bg-slate-950/40 p-1 gap-1">
              {[
                { id: 'file', label: 'Input file' },
                { id: 'range', label: 'IP range / CIDR' },
                { id: 'single', label: 'Single IPs' },
              ].map(m => (
                <button
                  key={m.id}
                  onClick={() => updateConfig({ targetMode: m.id })}
                  disabled={scanning}
                  className={`px-4 py-1.5 rounded-lg text-sm font-medium transition disabled:opacity-50 ${
                    config.targetMode === m.id
                      ? 'bg-indigo-600 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {config.targetMode === 'file' && (
              <div className="md:col-span-2">
                <label className="label">Input file path</label>
                <input
                  type="text"
                  value={config.inputFile}
                  onChange={(e) => updateConfig({ inputFile: e.target.value })}
                  className="input mono"
                  disabled={scanning}
                />
                <p className="text-xs text-slate-500 mt-1">
                  One IP range per line (x.x.x.x-y.y.y.y or x.x.x.x/24)
                </p>
              </div>
            )}
            {config.targetMode === 'range' && (
              <div className="md:col-span-2">
                <label className="label">IP range</label>
                <input
                  type="text"
                  value={config.ipRange}
                  onChange={(e) => updateConfig({ ipRange: e.target.value })}
                  className="input mono"
                  placeholder="192.168.1.0-192.168.1.255 or 10.0.0.0/24"
                  disabled={scanning}
                />
              </div>
            )}
            {config.targetMode === 'single' && (
              <div className="md:col-span-2">
                <label className="label">Single IP address(es)</label>
                <textarea
                  rows={2}
                  value={config.singleIps}
                  onChange={(e) => updateConfig({ singleIps: e.target.value })}
                  className="textarea mono"
                  placeholder="1.2.3.4, 5.6.7.8  (comma, space or newline separated)"
                  disabled={scanning}
                />
                <p className="text-xs text-slate-500 mt-1">Enter one or more individual IPs to scan directly.</p>
              </div>
            )}

            <div>
              <label className="label">Ports (comma-separated)</label>
              <input
                type="text"
                value={config.ports}
                onChange={(e) => updateConfig({ ports: e.target.value })}
                className="input mono"
                disabled={scanning}
              />
            </div>
            <div>
              <label className="label">Concurrent threads</label>
              <input
                type="number"
                value={config.threads}
                onChange={(e) => updateConfig({ threads: parseInt(e.target.value) })}
                className="input"
                disabled={scanning}
              />
            </div>
          </div>

          {/* Vulnerability checks (collapsible) */}
          <div className="mt-5 rounded-xl border border-slate-800 bg-slate-950/40">
            <div className="flex items-center justify-between p-3">
              <button
                type="button"
                onClick={() => setVulnPanelOpen(o => !o)}
                className="flex items-center gap-2 text-left"
              >
                <span className={`text-slate-400 transition-transform ${vulnPanelOpen ? 'rotate-90' : ''}`}>▶</span>
                <AlertIcon />
                <span className="text-sm font-semibold text-slate-200">Check for Vulnerabilities</span>
                <span className="text-xs text-slate-500">
                  ({enabledVulnIds.length}/{vulnCheckOptions.length} enabled)
                </span>
              </button>
              {vulnPanelOpen && (
                <div className="flex gap-2">
                  <button onClick={() => setAllVulnChecks(true)} disabled={scanning}
                    className="btn-ghost btn-sm">Select all</button>
                  <button onClick={() => setAllVulnChecks(false)} disabled={scanning}
                    className="btn-ghost btn-sm">None</button>
                </div>
              )}
            </div>
            {vulnPanelOpen && (
              <div className="px-4 pb-4">
                {vulnCheckOptions.length === 0 ? (
                  <p className="text-xs text-slate-500">No vuln checks available.</p>
                ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {vulnCheckOptions.map(c => (
                      <label key={c.id}
                        className="flex items-start gap-2.5 rounded-lg px-2 py-1.5 hover:bg-slate-800/50 cursor-pointer">
                        <input
                          type="checkbox"
                          className="checkbox mt-0.5"
                          checked={isVulnEnabled(c.id)}
                          onChange={() => toggleVulnCheck(c.id)}
                          disabled={scanning}
                        />
                        <span className="text-sm text-slate-300 leading-snug">{c.label}</span>
                      </label>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="flex flex-wrap gap-3 mt-6">
            {!scanning ? (
              <button onClick={startScan} className="btn-success">
                <PlayIcon /> Start Scan
              </button>
            ) : (
              <button onClick={stopScan} className="btn-danger">
                <StopIcon /> Stop Scan
              </button>
            )}
            <button onClick={() => exportResults('json')} className="btn-ghost ml-auto" disabled={results.length === 0}>
              <DownloadIcon /> Export JSON
            </button>
            <button onClick={() => exportResults('csv')} className="btn-ghost" disabled={results.length === 0}>
              <DownloadIcon /> Export CSV
            </button>
          </div>
        </div>

        <div className="card card-pad">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
            <h2 className="text-lg font-semibold text-white">Discovered Websites <span className="text-slate-500 font-normal">({filteredResults.length})</span></h2>
            <input
              type="text"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              placeholder="Filter results…"
              className="input max-w-xs"
            />
          </div>

          <div className="flex flex-wrap gap-2 mb-4">
            {[
              { id: 'all', label: `All (${categoryCounts.all})` },
              { id: 'openDirectory', label: `Open Directories (${categoryCounts.openDirectory})` },
              { id: 'login', label: `Login Pages (${categoryCounts.login})` },
              { id: 'sensitiveFiles', label: `Sensitive Files (${categoryCounts.sensitiveFiles})` },
              { id: 'vulnerabilities', label: `Vulnerabilities (${categoryCounts.vulnerabilities})` },
            ].map(f => (
              <button
                key={f.id}
                onClick={() => toggleFilter(f.id)}
                className={activeFilters[f.id] ? 'chip-on' : 'chip-off'}
              >
                {f.label}
              </button>
            ))}
          </div>

          <div className="space-y-3 max-h-[600px] overflow-y-auto">
            {filteredResults.length === 0 ? (
              <div className="text-center py-12 text-slate-400">
                {scanning ? 'Scanning for open directories...' : 'No results yet. Configure and start a scan.'}
              </div>
            ) : (
              filteredResults.map((result) => (
                <div
                  key={result.id}
                  className="bg-slate-900/50 rounded-lg p-4 border border-slate-700 hover:border-purple-500 transition-all cursor-pointer"
                  onClick={() => setSelectedResult(selectedResult?.id === result.id ? null : result)}
                >
                  <div className="flex items-start justify-between">
                    <div className="flex-1">
                      <div className="flex items-center gap-2 mb-2 flex-wrap">
                        <a
                          href={result.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-blue-400 hover:text-blue-300 font-mono text-sm"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {result.url}
                        </a>
                        {result.is_directory_listing && (
                          <span className="bg-yellow-500/20 text-yellow-400 px-2 py-1 rounded text-xs flex items-center gap-1 border border-yellow-500/30">
                            <FolderIcon />
                            Open Directory
                          </span>
                        )}
                        {result.has_login && !result.default_credentials && (
                          <span className="bg-red-500/20 text-red-400 px-2 py-1 rounded text-xs flex items-center gap-1 border border-red-500/30">
                            <LockIcon />
                            Login
                          </span>
                        )}
                        {result.default_credentials && (
                          <span className="bg-green-500/20 text-green-400 px-2 py-1 rounded text-xs flex items-center gap-1 border border-green-500/30 font-bold animate-pulse">
                            <KeyIcon />
                            Default Creds Found!
                          </span>
                        )}
                        {result.findings_count > 0 && (
                          <span className="bg-red-500/20 text-red-400 px-2 py-1 rounded text-xs flex items-center gap-1 border border-red-500/30 font-bold">
                            <AlertIcon />
                            {result.findings_count} Sensitive Files
                          </span>
                        )}
                        {result.vulnerabilities && result.vulnerabilities.length > 0 && (
                          <span className="bg-purple-500/20 text-purple-400 px-2 py-1 rounded text-xs flex items-center gap-1 border border-purple-500/30 font-bold">
                            <AlertIcon />
                            {result.vulnerabilities.length} CVE
                          </span>
                        )}
                        {result.active_probe_findings && result.active_probe_findings.length > 0 && (
                          <span className="bg-red-600/30 text-red-300 px-2 py-1 rounded text-xs flex items-center gap-1 border border-red-500/50 font-bold animate-pulse">
                            🎯 {result.active_probe_findings.filter(f => f.confirmed).length > 0
                              ? `${result.active_probe_findings.filter(f => f.confirmed).length} Confirmed`
                              : `${result.active_probe_findings.length} Probe`}
                          </span>
                        )}
                      </div>
                      <div className="text-white font-semibold mb-1">{result.title}</div>
                      <div className="text-slate-400 text-sm">
                        Server: {result.server} | IP: {result.ip}:{result.port}
                      </div>
                      
                      {result.vulnerabilities && result.vulnerabilities.length > 0 && (
                        <div className="mt-2 space-y-1">
                          {result.vulnerabilities.map((vuln, idx) => (
                            <div key={idx} className="bg-purple-500/10 border border-purple-500/30 rounded px-2 py-1 text-xs">
                              <span className={`font-bold ${vuln.severity === 'CRITICAL' ? 'text-red-400' : 'text-orange-400'}`}>
                                [{vuln.severity}]
                              </span>
                              <span className="text-purple-300 ml-2">{vuln.cve}</span>
                              <span className="text-slate-400 ml-2">– {vuln.description}</span>
                            </div>
                          ))}
                        </div>
                      )}
                      {result.active_probe_findings && result.active_probe_findings.length > 0 && (
                        <div className="mt-2 space-y-1">
                          {result.active_probe_findings.map((f, idx) => (
                            <div key={idx} className={`border rounded px-2 py-1 text-xs ${f.confirmed ? 'bg-red-600/20 border-red-500/50' : 'bg-orange-500/10 border-orange-500/30'}`}>
                              <span className="mr-1">{f.confirmed ? '✅' : '⚠️'}</span>
                              <span className={`font-bold ${f.severity === 'CRITICAL' ? 'text-red-400' : 'text-orange-400'}`}>
                                [{f.severity}]
                              </span>
                              <span className="text-yellow-300 ml-2">{f.cve}</span>
                              <span className="text-slate-400 ml-2">– {f.description}</span>
                              {f.probe_url && (
                                <a href={f.probe_url} target="_blank" rel="noopener noreferrer"
                                   className="ml-2 text-blue-400 hover:text-blue-300" onClick={e => e.stopPropagation()}>
                                  [probe]
                                </a>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                    {result.screenshot && (
                      <div className="ml-4 shrink-0">
                        <img
                          src={`data:image/png;base64,${result.screenshot}`}
                          alt="screenshot"
                          loading="lazy"
                          onClick={(e) => { e.stopPropagation(); setLightbox(result.screenshot); }}
                          className="w-32 h-20 object-cover object-top rounded border border-slate-700 cursor-zoom-in hover:border-indigo-500 transition"
                        />
                        <div className="text-xs text-slate-500 text-center mt-1">Screenshot</div>
                      </div>
                    )}
                  </div>

                  {selectedResult?.id === result.id && (
                    <>
                      {result.default_credentials && (
                        <div className="mt-4 pt-4 border-t border-slate-700">
                          <h4 className="text-sm font-semibold mb-3 flex items-center gap-2 text-green-400">
                            <KeyIcon />
                            Default Credentials Found
                          </h4>
                          <div className="bg-green-500/10 border border-green-500/30 rounded p-4">
                            <div className="grid grid-cols-2 gap-3 mb-3">
                              <div>
                                <div className="text-xs text-slate-400 mb-1">Username</div>
                                <div className="font-mono text-green-300 font-bold">{result.default_credentials.username}</div>
                              </div>
                              <div>
                                <div className="text-xs text-slate-400 mb-1">Password</div>
                                <div className="font-mono text-green-300 font-bold">{result.default_credentials.password || '(empty)'}</div>
                              </div>
                            </div>
                            <div className="mb-2">
                              <div className="text-xs text-slate-400 mb-1">Credential Type</div>
                              <div className="text-sm text-green-300">{result.default_credentials.credential_type}</div>
                            </div>
                            <div className="mb-2">
                              <div className="text-xs text-slate-400 mb-1">Login URL</div>
                              <a
                                href={result.default_credentials.login_url}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-sm text-blue-400 hover:text-blue-300 font-mono break-all"
                                onClick={(e) => e.stopPropagation()}
                              >
                                {result.default_credentials.login_url}
                              </a>
                            </div>
                            {result.default_credentials.redirect_location && (
                              <div>
                                <div className="text-xs text-slate-400 mb-1">HTTP Redirect Location</div>
                                <div className="text-sm text-yellow-300 font-mono break-all">
                                  {result.default_credentials.redirect_location}
                                </div>
                              </div>
                            )}
                          </div>
                        </div>
                      )}

                      {result.findings && (
                        <div className="mt-4 pt-4 border-t border-slate-700">
                          <h4 className="text-sm font-semibold mb-3 flex items-center gap-2">
                            <AlertIcon />
                            Sensitive Files Found ({result.findings.length})
                          </h4>
                          <div className="space-y-2">
                            {result.findings.map((finding, idx) => (
                              <div
                                key={idx}
                                className={`flex items-center justify-between p-3 rounded border ${getCategoryColor(finding.category)}`}
                              >
                                <div className="flex items-center gap-3 flex-1">
                                  {getCategoryIcon(finding.category)}
                                  <div className="flex-1">
                                    <a
                                      href={finding.url}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="font-mono text-sm hover:underline"
                                      onClick={(e) => e.stopPropagation()}
                                    >
                                      {finding.filename}
                                    </a>
                                    <div className="text-xs opacity-75 mt-1">
                                      Category: {finding.category.toUpperCase()}
                                      {finding.has_secrets && (
                                        <span className="ml-2 text-red-400 font-bold">
                                          🔐 {finding.secrets.total_secrets} SECRET(S)!
                                        </span>
                                      )}
                                    </div>
                                    {finding.has_secrets && finding.secrets && (
                                      <div className="mt-2 space-y-1">
                                        {finding.secrets.findings.map((secret, sidx) => (
                                          <div key={sidx} className="text-xs bg-red-900/20 border border-red-500/30 rounded px-2 py-1">
                                            <span className={`font-bold ${
                                              secret.severity === 'CRITICAL' ? 'text-red-400' :
                                              secret.severity === 'HIGH' ? 'text-orange-400' : 'text-yellow-400'
                                            }`}>
                                              [{secret.severity}]
                                            </span>
                                            <span className="text-purple-300 ml-2">{secret.type.replace(/_/g, ' ').toUpperCase()}</span>
                                            <div className="text-slate-400 font-mono mt-1 break-all text-xs">
                                              {secret.value}
                                            </div>
                                          </div>
                                        ))}
                                      </div>
                                    )}
                                  </div>
                                </div>
                                <div className="text-xs opacity-75">
                                  {finding.size}
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </div>
  );

  const activeNav = NAV_ITEMS.find(i => i.id === currentView);

  return (
    <div className="min-h-screen flex">
      {/* Mobile hamburger */}
      <button
        onClick={() => setSidebarOpen(!sidebarOpen)}
        className="lg:hidden fixed top-3 left-3 z-50 bg-slate-800/90 p-2 rounded-lg border border-slate-700"
      >
        <span className="text-xl">{sidebarOpen ? '✕' : '☰'}</span>
      </button>

      {/* Overlay for mobile */}
      {sidebarOpen && (
        <div
          className="lg:hidden fixed inset-0 bg-black/60 z-30 backdrop-blur-sm"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside className={`
        fixed lg:sticky top-0 left-0 h-screen z-40
        w-60 bg-slate-950/80 backdrop-blur-xl border-r border-slate-800
        flex flex-col
        transition-transform duration-200 ease-in-out
        ${sidebarOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'}
      `}>
        <div className="px-5 py-5 flex items-center gap-3">
          <div className="h-9 w-9 rounded-xl bg-gradient-to-br from-indigo-500 to-violet-600 flex items-center justify-center text-white font-bold shadow-lg shadow-indigo-900/40">DS</div>
          <div>
            <h1 className="text-sm font-bold text-white leading-tight">Deep Web Scanner</h1>
            <p className="text-[11px] text-slate-500">Security Research</p>
          </div>
        </div>
        <div className="divider mx-3" />
        <nav className="flex-1 py-3 overflow-y-auto">
          {NAV_ITEMS.map((item) => (
            <div
              key={item.id}
              onClick={() => { setCurrentView(item.id); setSidebarOpen(false); }}
              className={`nav-item ${currentView === item.id ? 'nav-item-active' : ''}`}
            >
              <span className="text-base w-5 text-center">{item.icon}</span>
              <span>{item.label}</span>
            </div>
          ))}
        </nav>
        <div className="divider mx-3" />
        <div className="px-5 py-3 flex items-center gap-2 text-xs">
          <span className={`h-2 w-2 rounded-full ${scanning ? 'bg-emerald-400 animate-pulse' : 'bg-slate-600'}`} />
          <span className="text-slate-400">{scanning ? 'Scan running' : 'Idle'}</span>
        </div>
      </aside>

      {/* Main content */}
      <div className="flex-1 min-h-screen flex flex-col">
        <header className="sticky top-0 z-20 h-14 flex items-center justify-between px-6 lg:px-8 border-b border-slate-800 bg-slate-950/70 backdrop-blur-xl">
          <div className="flex items-center gap-2 pl-10 lg:pl-0">
            <span className="text-base">{activeNav?.icon}</span>
            <span className="text-sm font-semibold text-white">{activeNav?.label || 'Scanner'}</span>
          </div>
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span className="hidden sm:inline">IPs</span>
            <span className="badge-info mono">{stats.totalScanned.toLocaleString()}</span>
            <span className="hidden sm:inline">Found</span>
            <span className="badge-success mono">{stats.webserversFound}</span>
          </div>
        </header>
        <main className="flex-1 overflow-auto">
          <Suspense fallback={<div className="text-slate-400 p-8">Loading…</div>}>
            {renderContent()}
          </Suspense>
        </main>
      </div>

      {/* Screenshot lightbox */}
      {lightbox && (
        <div
          className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-6 cursor-zoom-out"
          onClick={() => setLightbox(null)}
        >
          <img
            src={`data:image/png;base64,${lightbox}`}
            alt="screenshot"
            className="max-h-[92vh] max-w-[92vw] rounded-lg border border-slate-600 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          />
          <button
            onClick={() => setLightbox(null)}
            className="absolute top-4 right-5 text-slate-300 hover:text-white text-3xl leading-none"
          >×</button>
        </div>
      )}
    </div>
  );
};

export default DeepWebScanner;