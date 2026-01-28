import React, { useState, useEffect, useCallback } from 'react';

const ErrorIcon = () => <span>X</span>;
const WarningIcon = () => <span>!</span>;
const InfoIcon = () => <span>i</span>;
const RefreshIcon = () => <span>R</span>;
const TrashIcon = () => <span>T</span>;

const LogViewer = () => {
  const [logs, setLogs] = useState([]);
  const [totalCount, setTotalCount] = useState(0);
  const [summary, setSummary] = useState({ by_level: {}, by_component: {}, recent_errors_24h: 0, total: 0 });
  const [loading, setLoading] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);

  // Filter state
  const [filters, setFilters] = useState({
    level: '',
    component: '',
    limit: 100,
    offset: 0
  });

  const [selectedLog, setSelectedLog] = useState(null);

  const fetchLogs = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (filters.level) params.append('level', filters.level);
      if (filters.component) params.append('component', filters.component);
      params.append('limit', filters.limit);
      params.append('offset', filters.offset);

      const response = await fetch(`/api/logs?${params}`);
      if (response.ok) {
        const data = await response.json();
        setLogs(data.logs || []);
        setTotalCount(data.total || 0);
        setSummary(data.summary || { by_level: {}, by_component: {}, recent_errors_24h: 0, total: 0 });
      }
    } catch (error) {
      console.error('Failed to fetch logs:', error);
    } finally {
      setLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    fetchLogs();
  }, [fetchLogs]);

  // Auto-refresh every 10 seconds
  useEffect(() => {
    if (!autoRefresh) return;
    const interval = setInterval(fetchLogs, 10000);
    return () => clearInterval(interval);
  }, [autoRefresh, fetchLogs]);

  const clearLogs = async (olderThanDays = null) => {
    const message = olderThanDays
      ? `Clear logs older than ${olderThanDays} days?`
      : 'Clear ALL logs? This cannot be undone.';

    if (!window.confirm(message)) return;

    try {
      const params = olderThanDays ? `?older_than_days=${olderThanDays}` : '';
      const response = await fetch(`/api/logs${params}`, { method: 'DELETE' });
      if (response.ok) {
        fetchLogs();
      }
    } catch (error) {
      console.error('Failed to clear logs:', error);
    }
  };

  const getLevelIcon = (level) => {
    switch (level) {
      case 'ERROR': return <ErrorIcon />;
      case 'WARNING': return <WarningIcon />;
      default: return <InfoIcon />;
    }
  };

  const getLevelColor = (level) => {
    switch (level) {
      case 'ERROR': return 'bg-red-500/20 text-red-400 border-red-500/30';
      case 'WARNING': return 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30';
      default: return 'bg-blue-500/20 text-blue-400 border-blue-500/30';
    }
  };

  const getComponentColor = (component) => {
    const colors = {
      'SCANNER': 'bg-purple-500/20 text-purple-400',
      'WATCHDOG': 'bg-orange-500/20 text-orange-400',
      'API': 'bg-cyan-500/20 text-cyan-400',
      'DATABASE': 'bg-green-500/20 text-green-400',
      'TELEGRAM': 'bg-blue-500/20 text-blue-400'
    };
    return colors[component] || 'bg-slate-500/20 text-slate-400';
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900 text-white p-6">
      <div className="max-w-7xl mx-auto">
        <div className="mb-8">
          <h1 className="text-4xl font-bold mb-2 bg-gradient-to-r from-red-400 to-orange-400 bg-clip-text text-transparent">
            System Logs
          </h1>
          <p className="text-slate-400">Monitor errors, warnings, and system events</p>
        </div>

        {/* Statistics */}
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4 mb-6">
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-4 border border-slate-700">
            <div className="flex items-center justify-between mb-2">
              <span className="text-2xl">T</span>
              <span className="text-2xl font-bold">{summary.total || 0}</span>
            </div>
            <div className="text-sm text-slate-400">Total Logs</div>
          </div>
          <div className="bg-red-900/30 backdrop-blur-sm rounded-lg p-4 border border-red-700/50">
            <div className="flex items-center justify-between mb-2">
              <ErrorIcon />
              <span className="text-2xl font-bold text-red-400">{summary.by_level?.ERROR || 0}</span>
            </div>
            <div className="text-sm text-red-400">Errors</div>
          </div>
          <div className="bg-yellow-900/30 backdrop-blur-sm rounded-lg p-4 border border-yellow-700/50">
            <div className="flex items-center justify-between mb-2">
              <WarningIcon />
              <span className="text-2xl font-bold text-yellow-400">{summary.by_level?.WARNING || 0}</span>
            </div>
            <div className="text-sm text-yellow-400">Warnings</div>
          </div>
          <div className="bg-blue-900/30 backdrop-blur-sm rounded-lg p-4 border border-blue-700/50">
            <div className="flex items-center justify-between mb-2">
              <InfoIcon />
              <span className="text-2xl font-bold text-blue-400">{summary.by_level?.INFO || 0}</span>
            </div>
            <div className="text-sm text-blue-400">Info</div>
          </div>
          <div className="bg-red-900/50 backdrop-blur-sm rounded-lg p-4 border border-red-600">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xl">24h</span>
              <span className="text-2xl font-bold text-red-300">{summary.recent_errors_24h || 0}</span>
            </div>
            <div className="text-sm text-red-300">Errors (24h)</div>
          </div>
        </div>

        {/* Component Pills */}
        {Object.keys(summary.by_component || {}).length > 0 && (
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-6 mb-6 border border-slate-700">
            <h3 className="text-lg font-semibold mb-3">Logs by Component</h3>
            <div className="flex flex-wrap gap-2">
              <button
                onClick={() => setFilters({...filters, component: '', offset: 0})}
                className={`px-4 py-2 rounded-lg text-sm font-semibold transition-all ${
                  filters.component === ''
                    ? 'bg-purple-500 text-white'
                    : 'bg-slate-700 text-slate-300 hover:bg-slate-600'
                }`}
              >
                All ({summary.total})
              </button>
              {Object.entries(summary.by_component).map(([component, count]) => (
                <button
                  key={component}
                  onClick={() => setFilters({...filters, component, offset: 0})}
                  className={`px-4 py-2 rounded-lg text-sm font-semibold transition-all ${
                    filters.component === component
                      ? 'bg-purple-500 text-white'
                      : 'bg-slate-700 text-slate-300 hover:bg-slate-600'
                  }`}
                >
                  {component} ({count})
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Filters */}
        <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-6 mb-6 border border-slate-700">
          <h3 className="text-lg font-semibold mb-4">Filters & Actions</h3>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-4">
            <div>
              <label className="block text-sm text-slate-400 mb-2">Log Level</label>
              <select
                value={filters.level}
                onChange={(e) => setFilters({...filters, level: e.target.value, offset: 0})}
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-3 py-2 text-white focus:outline-none focus:border-purple-500"
              >
                <option value="">All Levels</option>
                <option value="ERROR">Errors Only</option>
                <option value="WARNING">Warnings Only</option>
                <option value="INFO">Info Only</option>
              </select>
            </div>
            <div>
              <label className="block text-sm text-slate-400 mb-2">Results per page</label>
              <select
                value={filters.limit}
                onChange={(e) => setFilters({...filters, limit: parseInt(e.target.value), offset: 0})}
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-3 py-2 text-white focus:outline-none focus:border-purple-500"
              >
                <option value={50}>50</option>
                <option value={100}>100</option>
                <option value={250}>250</option>
                <option value={500}>500</option>
              </select>
            </div>
            <div>
              <label className="block text-sm text-slate-400 mb-2">Auto-refresh</label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoRefresh}
                  onChange={(e) => setAutoRefresh(e.target.checked)}
                  className="w-4 h-4"
                />
                <span className="text-sm">Refresh every 10 seconds</span>
              </label>
            </div>
          </div>

          <div className="flex flex-wrap gap-3">
            <button
              onClick={fetchLogs}
              className="bg-purple-600 hover:bg-purple-700 px-6 py-2 rounded font-semibold transition flex items-center gap-2"
            >
              <RefreshIcon /> Refresh
            </button>
            <button
              onClick={() => setFilters({ level: '', component: '', limit: 100, offset: 0 })}
              className="bg-slate-700 hover:bg-slate-600 px-6 py-2 rounded font-semibold transition"
            >
              Reset Filters
            </button>
            <div className="flex gap-2 ml-auto">
              <button
                onClick={() => clearLogs(7)}
                className="bg-orange-600 hover:bg-orange-700 px-4 py-2 rounded font-semibold transition"
              >
                Clear 7 days old
              </button>
              <button
                onClick={() => clearLogs()}
                className="bg-red-600 hover:bg-red-700 px-4 py-2 rounded font-semibold transition flex items-center gap-2"
              >
                <TrashIcon /> Clear All
              </button>
            </div>
          </div>
        </div>

        {/* Pagination */}
        {totalCount > filters.limit && (
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-4 mb-6 border border-slate-700">
            <div className="flex items-center justify-between">
              <button
                onClick={() => setFilters({...filters, offset: Math.max(0, filters.offset - filters.limit)})}
                disabled={filters.offset === 0}
                className="bg-slate-700 hover:bg-slate-600 disabled:opacity-50 disabled:cursor-not-allowed px-4 py-2 rounded font-semibold transition"
              >
                Previous
              </button>
              <span className="text-sm text-slate-400">
                Showing {filters.offset + 1} - {Math.min(filters.offset + filters.limit, totalCount)} of {totalCount}
              </span>
              <button
                onClick={() => setFilters({...filters, offset: filters.offset + filters.limit})}
                disabled={filters.offset + filters.limit >= totalCount}
                className="bg-slate-700 hover:bg-slate-600 disabled:opacity-50 disabled:cursor-not-allowed px-4 py-2 rounded font-semibold transition"
              >
                Next
              </button>
            </div>
          </div>
        )}

        {/* Logs List */}
        <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-6 border border-slate-700">
          <h3 className="text-lg font-semibold mb-4">
            Log Entries ({logs.length} {logs.length !== totalCount ? `of ${totalCount}` : ''})
          </h3>

          {loading ? (
            <div className="text-center py-12 text-slate-400">
              <div className="animate-spin inline-block">...</div>
              <p className="mt-2">Loading logs...</p>
            </div>
          ) : logs.length === 0 ? (
            <div className="text-center py-12 text-slate-400">
              No logs found. The system is running smoothly!
            </div>
          ) : (
            <div className="space-y-2 max-h-[800px] overflow-y-auto font-mono text-sm">
              {logs.map((log) => (
                <div
                  key={log.id}
                  className={`rounded-lg p-3 border cursor-pointer transition-all hover:border-purple-500 ${
                    log.level === 'ERROR' ? 'bg-red-900/20 border-red-700/50' :
                    log.level === 'WARNING' ? 'bg-yellow-900/20 border-yellow-700/50' :
                    'bg-slate-900/50 border-slate-700'
                  }`}
                  onClick={() => setSelectedLog(selectedLog?.id === log.id ? null : log)}
                >
                  <div className="flex items-start gap-3">
                    <span className={`px-2 py-0.5 rounded text-xs font-bold border ${getLevelColor(log.level)}`}>
                      {log.level}
                    </span>
                    <span className={`px-2 py-0.5 rounded text-xs ${getComponentColor(log.component)}`}>
                      {log.component}
                    </span>
                    <span className="text-slate-400 text-xs">
                      {new Date(log.timestamp).toLocaleString()}
                    </span>
                    {log.error_type && (
                      <span className="px-2 py-0.5 rounded text-xs bg-red-600/30 text-red-300">
                        {log.error_type}
                      </span>
                    )}
                  </div>
                  <div className="mt-2 text-white">
                    {log.message}
                  </div>
                  {log.ip_range && (
                    <div className="mt-1 text-xs text-slate-500">
                      IP Range: {log.ip_range}
                    </div>
                  )}

                  {selectedLog?.id === log.id && log.details && (
                    <div className="mt-3 p-3 bg-slate-950/50 rounded border border-slate-700">
                      <div className="text-xs text-slate-400 mb-1">Details:</div>
                      <pre className="text-xs text-slate-300 whitespace-pre-wrap break-all">
                        {log.details}
                      </pre>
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

export default LogViewer;
