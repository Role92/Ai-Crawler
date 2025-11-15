import React, { useState, useEffect, useRef } from 'react';

const PlayIcon = () => <span>▶</span>;
const StopIcon = () => <span>■</span>;
const DatabaseIcon = () => <span>💾</span>;
const FolderIcon = () => <span>📁</span>;
const FileIcon = () => <span>📄</span>;
const ServerIcon = () => <span>🖥️</span>;
const KeyIcon = () => <span>🔑</span>;

const SMBScanner = () => {
  const [scanning, setScanning] = useState(false);
  const [results, setResults] = useState([]);
  const [stats, setStats] = useState({
    total_checked: 0,
    smb_open: 0,
    readable_shares: 0,
    current_ip: null
  });
  const [config, setConfig] = useState({
    inputFile: '/app/input/ip_ranges.txt',
    scanDatabase: false,
    threads: 20,
    username: 'peter',
    password: 'Guest'
  });
  const [selectedResult, setSelectedResult] = useState(null);
  const ws = useRef(null);

  useEffect(() => {
    // Connect WebSocket for real-time updates
    const connectWebSocket = () => {
      const wsUrl = `ws://${window.location.hostname}:8000/ws`;
      ws.current = new WebSocket(wsUrl);

      ws.current.onopen = () => {
        console.log('SMB Scanner WebSocket connected');
      };

      ws.current.onmessage = (event) => {
        const data = JSON.parse(event.data);

        if (data.type === 'smb_stats') {
          setStats(data.data);
        } else if (data.type === 'smb_result') {
          setResults(prev => [data.data, ...prev]);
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

    // Fetch initial status
    const fetchStatus = async () => {
      try {
        const response = await fetch('http://localhost:8000/api/smb/scan/status');
        if (response.ok) {
          const data = await response.json();
          setScanning(data.running);
          if (data.stats) {
            setStats(data.stats);
          }
        }
      } catch (error) {
        console.error('Failed to fetch SMB status:', error);
      }
    };

    fetchStatus();

    return () => {
      if (ws.current) {
        ws.current.close();
      }
    };
  }, []);

  const startScan = async () => {
    try {
      const response = await fetch('http://localhost:8000/api/smb/scan/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          input_file: config.inputFile,
          scan_database: config.scanDatabase,
          threads: config.threads,
          username: config.username,
          password: config.password
        })
      });

      if (response.ok) {
        setScanning(true);
        setResults([]);
        setStats({
          total_checked: 0,
          smb_open: 0,
          readable_shares: 0,
          current_ip: null
        });
      }
    } catch (error) {
      console.error('Failed to start SMB scan:', error);
      alert('Failed to start SMB scan');
    }
  };

  const stopScan = async () => {
    try {
      await fetch('http://localhost:8000/api/smb/scan/stop', { method: 'POST' });
      setScanning(false);
    } catch (error) {
      console.error('Failed to stop SMB scan:', error);
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-indigo-900 to-slate-900 text-white p-6">
      <div className="max-w-7xl mx-auto">
        <div className="mb-8">
          <h1 className="text-4xl font-bold mb-2 bg-gradient-to-r from-indigo-400 to-cyan-400 bg-clip-text text-transparent">
            SMB Share Scanner
          </h1>
          <p className="text-slate-400">Automated SMB share discovery and enumeration on port 445</p>
        </div>

        {/* Stats */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-4 border border-slate-700">
            <div className="flex items-center justify-between mb-2">
              <ServerIcon />
              <span className="text-2xl font-bold">{stats.total_checked}</span>
            </div>
            <div className="text-sm text-slate-400">IPs Checked</div>
          </div>
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-4 border border-slate-700">
            <div className="flex items-center justify-between mb-2">
              <ServerIcon />
              <span className="text-2xl font-bold">{stats.smb_open}</span>
            </div>
            <div className="text-sm text-slate-400">SMB Port Open</div>
          </div>
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-4 border border-slate-700">
            <div className="flex items-center justify-between mb-2">
              <FolderIcon />
              <span className="text-2xl font-bold text-green-400">{stats.readable_shares}</span>
            </div>
            <div className="text-sm text-slate-400">Readable Shares</div>
          </div>
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-4 border border-slate-700">
            <div className="flex items-center justify-between mb-2">
              <DatabaseIcon />
              <span className="text-2xl font-bold">{results.length}</span>
            </div>
            <div className="text-sm text-slate-400">Hosts Found</div>
          </div>
        </div>

        {/* Current IP */}
        {scanning && stats.current_ip && (
          <div className="bg-gradient-to-r from-indigo-500/20 to-cyan-500/20 backdrop-blur-sm rounded-lg p-4 mb-6 border border-indigo-500/50">
            <div className="flex items-center gap-3">
              <div className="animate-pulse">
                <ServerIcon />
              </div>
              <div className="flex-1">
                <div className="text-sm text-slate-400 mb-1">Currently Scanning</div>
                <div className="font-mono font-bold text-indigo-300">{stats.current_ip}</div>
              </div>
            </div>
          </div>
        )}

        {/* Configuration */}
        <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-6 mb-6 border border-slate-700">
          <h2 className="text-xl font-semibold mb-4">SMB Scan Configuration</h2>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
            <div>
              <label className="block text-sm text-slate-400 mb-2">SMB Username</label>
              <input
                type="text"
                value={config.username}
                onChange={(e) => setConfig({...config, username: e.target.value})}
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-3 py-2 text-white focus:outline-none focus:border-indigo-500"
                disabled={scanning}
              />
            </div>
            <div>
              <label className="block text-sm text-slate-400 mb-2">SMB Password</label>
              <input
                type="text"
                value={config.password}
                onChange={(e) => setConfig({...config, password: e.target.value})}
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-3 py-2 text-white focus:outline-none focus:border-indigo-500"
                disabled={scanning}
              />
            </div>
            <div>
              <label className="block text-sm text-slate-400 mb-2">Input File Path</label>
              <input
                type="text"
                value={config.inputFile}
                onChange={(e) => setConfig({...config, inputFile: e.target.value})}
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-3 py-2 text-white focus:outline-none focus:border-indigo-500"
                disabled={scanning || config.scanDatabase}
              />
            </div>
            <div>
              <label className="block text-sm text-slate-400 mb-2">Concurrent Threads</label>
              <input
                type="number"
                value={config.threads}
                onChange={(e) => setConfig({...config, threads: parseInt(e.target.value)})}
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-3 py-2 text-white focus:outline-none focus:border-indigo-500"
                disabled={scanning}
              />
            </div>
          </div>

          <div className="mb-4 p-4 bg-indigo-900/20 border border-indigo-600/50 rounded">
            <label className="flex items-center cursor-pointer">
              <input
                type="checkbox"
                checked={config.scanDatabase}
                onChange={(e) => setConfig({...config, scanDatabase: e.target.checked})}
                className="w-5 h-5 text-indigo-500 bg-slate-900 border-indigo-600 rounded focus:ring-indigo-500 focus:ring-2"
                disabled={scanning}
              />
              <span className="ml-3 flex items-center">
                <DatabaseIcon />
                <span className="ml-2 text-sm font-medium text-indigo-300">
                  Scan Existing IPs from Database
                </span>
              </span>
            </label>
            {config.scanDatabase && (
              <div className="mt-2 pl-8 text-xs text-indigo-200">
                <p>Will scan all unique IPs found in the web scanner database for SMB shares.</p>
              </div>
            )}
          </div>

          <div className="flex gap-3">
            {!scanning ? (
              <button
                onClick={startScan}
                className="flex items-center gap-2 bg-gradient-to-r from-green-500 to-emerald-600 hover:from-green-600 hover:to-emerald-700 px-6 py-2 rounded-lg font-semibold transition-all"
              >
                <PlayIcon />
                Start SMB Scan
              </button>
            ) : (
              <button
                onClick={stopScan}
                className="flex items-center gap-2 bg-gradient-to-r from-red-500 to-rose-600 hover:from-red-600 hover:to-rose-700 px-6 py-2 rounded-lg font-semibold transition-all"
              >
                <StopIcon />
                Stop Scan
              </button>
            )}
          </div>
        </div>

        {/* Results */}
        <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-6 border border-slate-700">
          <h2 className="text-xl font-semibold mb-4">Discovered SMB Shares ({results.length})</h2>

          {results.length === 0 ? (
            <div className="text-center py-12 text-slate-400">
              {scanning ? 'Scanning for SMB shares...' : 'No SMB shares discovered yet. Start a scan to find readable shares.'}
            </div>
          ) : (
            <div className="space-y-3 max-h-[600px] overflow-y-auto">
              {results.map((result, idx) => (
                <div
                  key={idx}
                  className="bg-slate-900/50 rounded-lg p-4 border border-slate-700 hover:border-indigo-500 transition-all cursor-pointer"
                  onClick={() => setSelectedResult(selectedResult === idx ? null : idx)}
                >
                  <div className="flex items-start justify-between">
                    <div className="flex-1">
                      <div className="flex items-center gap-3 mb-2">
                        <ServerIcon />
                        <span className="font-mono text-lg font-bold text-indigo-300">\\\\{result.ip}</span>
                        <span className="bg-green-500/20 text-green-400 px-3 py-1 rounded text-sm border border-green-500/30">
                          {result.share_count} Readable Share{result.share_count > 1 ? 's' : ''}
                        </span>
                      </div>
                      <div className="flex items-center gap-3 text-sm text-slate-400">
                        <KeyIcon />
                        <span className="font-mono">{result.username}:{result.password}</span>
                      </div>

                      {selectedResult === idx && (
                        <div className="mt-4 space-y-3">
                          {result.shares.map((share, shareIdx) => (
                            <div key={shareIdx} className="bg-indigo-500/10 border border-indigo-500/30 rounded p-3">
                              <div className="flex items-center gap-2 mb-2">
                                <FolderIcon />
                                <span className="font-mono font-bold text-indigo-300">\\\\{result.ip}\\{share.share}</span>
                                <span className="text-xs text-slate-400">({share.item_count} items)</span>
                              </div>
                              {share.contents && share.contents.length > 0 && (
                                <div className="mt-2 space-y-1">
                                  <div className="text-xs text-slate-400 mb-1">First {Math.min(10, share.contents.length)} items:</div>
                                  {share.contents.map((item, itemIdx) => (
                                    <div key={itemIdx} className="flex items-center gap-2 text-sm font-mono pl-4">
                                      {item.type === 'directory' ? <FolderIcon /> : <FileIcon />}
                                      <span className={item.type === 'directory' ? 'text-yellow-300' : 'text-slate-300'}>
                                        {item.name}
                                      </span>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default SMBScanner;
