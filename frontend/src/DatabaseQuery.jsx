import React, { useState, useEffect } from 'react';

const SearchIcon = () => <span>🔍</span>;
const FilterIcon = () => <span>🎯</span>;
const DatabaseIcon = () => <span>💾</span>;
const AlertIcon = () => <span>⚠</span>;
const FolderIcon = () => <span>📁</span>;
const LockIcon = () => <span>🔒</span>;
const KeyIcon = () => <span>🔑</span>;
const FileIcon = () => <span>📄</span>;
const UploadIcon = () => <span>📤</span>;
const ArchiveIcon = () => <span>📦</span>;
const DownloadIcon = () => <span>⬇️</span>;

const DatabaseQuery = () => {
  const [results, setResults] = useState([]);
  const [totalCount, setTotalCount] = useState(0);
  const [categories, setCategories] = useState({});
  const [loading, setLoading] = useState(false);

  // Filter state
  const [filters, setFilters] = useState({
    searchText: '',
    category: '',
    hasVulnerability: false,
    hasLoginForm: false,
    hasDefaultCreds: false,
    hasSecrets: false,
    limit: 100,
    offset: 0
  });

  const [selectedResult, setSelectedResult] = useState(null);

  useEffect(() => {
    fetchResults();
  }, [filters.category, filters.limit, filters.offset]);

  const fetchResults = async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (filters.limit) params.append('limit', filters.limit);
      if (filters.offset) params.append('offset', filters.offset);
      if (filters.category) params.append('category', filters.category);
      if (filters.searchText) params.append('search', filters.searchText);

      const response = await fetch(`/api/results?${params}`);
      if (response.ok) {
        const data = await response.json();
        setResults(data.results || []);
        setTotalCount(data.total || 0);
        setCategories(data.categories || {});
      }
    } catch (error) {
      console.error('Failed to fetch results:', error);
    } finally {
      setLoading(false);
    }
  };

  // Export URLs to text file
  const exportUrls = () => {
    const urls = filteredResults.map(r => r.url).join('\n');
    const blob = new Blob([urls], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'urls.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // Export IPs only to text file
  const exportIps = () => {
    const ips = [...new Set(filteredResults.map(r => r.ip))].join('\n');
    const blob = new Blob([ips], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'ips.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const clearDatabase = async () => {
    if (!window.confirm('Are you sure you want to clear ALL findings from the database? This cannot be undone.')) {
      return;
    }

    try {
      const response = await fetch('/api/results', {
        method: 'DELETE'
      });
      if (response.ok) {
        setResults([]);
        setTotalCount(0);
        setCategories({});
        alert('Database cleared successfully');
      }
    } catch (error) {
      console.error('Failed to clear database:', error);
      alert('Failed to clear database');
    }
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

  // Client-side filtering for boolean fields only (search is now server-side)
  const filteredResults = results.filter(r => {
    const matchesVuln = !filters.hasVulnerability || r.has_vulnerability;
    const matchesLogin = !filters.hasLoginForm || r.has_login_form;
    const matchesCreds = !filters.hasDefaultCreds || r.has_default_creds;
    const matchesSecrets = !filters.hasSecrets || r.has_secrets;

    return matchesVuln && matchesLogin && matchesCreds && matchesSecrets;
  });

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900 text-white p-6">
      <div className="max-w-7xl mx-auto">
        <div className="mb-8">
          <h1 className="text-4xl font-bold mb-2 bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent">
            Database Query & Filter
          </h1>
          <p className="text-slate-400">Search and filter all findings stored in the database</p>
        </div>

        {/* Statistics */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-4 border border-slate-700">
            <div className="flex items-center justify-between mb-2">
              <DatabaseIcon />
              <span className="text-2xl font-bold">{totalCount}</span>
            </div>
            <div className="text-sm text-slate-400">Total Findings</div>
          </div>
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-4 border border-slate-700">
            <div className="flex items-center justify-between mb-2">
              <AlertIcon />
              <span className="text-2xl font-bold">{Object.keys(categories).length}</span>
            </div>
            <div className="text-sm text-slate-400">Categories</div>
          </div>
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-4 border border-slate-700">
            <div className="flex items-center justify-between mb-2">
              <FolderIcon />
              <span className="text-2xl font-bold">{categories['directory_listing'] || 0}</span>
            </div>
            <div className="text-sm text-slate-400">Open Directories</div>
          </div>
          <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-4 border border-slate-700">
            <div className="flex items-center justify-between mb-2">
              <KeyIcon />
              <span className="text-2xl font-bold">
                {results.filter(r => r.has_default_creds).length}
              </span>
            </div>
            <div className="text-sm text-slate-400">Default Creds</div>
          </div>
        </div>

        {/* Category Pills */}
        <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-6 mb-6 border border-slate-700">
          <h3 className="text-lg font-semibold mb-3 flex items-center gap-2">
            <FilterIcon />
            Categories in Database
          </h3>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => setFilters({...filters, category: '', offset: 0})}
              className={`px-4 py-2 rounded-lg text-sm font-semibold transition-all ${
                filters.category === ''
                  ? 'bg-purple-500 text-white'
                  : 'bg-slate-700 text-slate-300 hover:bg-slate-600'
              }`}
            >
              All ({totalCount})
            </button>
            {Object.entries(categories).map(([category, count]) => (
              <button
                key={category}
                onClick={() => setFilters({...filters, category, offset: 0})}
                className={`px-4 py-2 rounded-lg text-sm font-semibold transition-all ${
                  filters.category === category
                    ? 'bg-purple-500 text-white'
                    : 'bg-slate-700 text-slate-300 hover:bg-slate-600'
                }`}
              >
                {category.replace(/_/g, ' ').toUpperCase()} ({count})
              </button>
            ))}
          </div>
        </div>

        {/* Filters */}
        <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-6 mb-6 border border-slate-700">
          <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
            <SearchIcon />
            Search & Filter
          </h3>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
            <div>
              <label className="block text-sm text-slate-400 mb-2">Search Text (URL, title, server)</label>
              <input
                type="text"
                value={filters.searchText}
                onChange={(e) => setFilters({...filters, searchText: e.target.value})}
                onKeyDown={(e) => e.key === 'Enter' && fetchResults()}
                placeholder="Search URL, title, server... (press Enter)"
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-3 py-2 text-white focus:outline-none focus:border-purple-500"
              />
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
                <option value={1000}>1000</option>
                <option value={0}>All</option>
              </select>
            </div>
          </div>

          <div className="flex flex-wrap gap-3 mb-4">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={filters.hasVulnerability}
                onChange={(e) => setFilters({...filters, hasVulnerability: e.target.checked})}
                className="w-4 h-4"
              />
              <span className="text-sm">Has Vulnerability</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={filters.hasLoginForm}
                onChange={(e) => setFilters({...filters, hasLoginForm: e.target.checked})}
                className="w-4 h-4"
              />
              <span className="text-sm">Has Login Form</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={filters.hasDefaultCreds}
                onChange={(e) => setFilters({...filters, hasDefaultCreds: e.target.checked})}
                className="w-4 h-4"
              />
              <span className="text-sm">Has Default Credentials</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={filters.hasSecrets}
                onChange={(e) => setFilters({...filters, hasSecrets: e.target.checked})}
                className="w-4 h-4"
              />
              <span className="text-sm">Has Secrets</span>
            </label>
          </div>

          <div className="flex flex-wrap gap-3">
            <button
              onClick={fetchResults}
              className="bg-purple-600 hover:bg-purple-700 px-6 py-2 rounded font-semibold transition"
            >
              Apply Filters
            </button>
            <button
              onClick={() => setFilters({
                searchText: '',
                category: '',
                hasVulnerability: false,
                hasLoginForm: false,
                hasDefaultCreds: false,
                hasSecrets: false,
                limit: 100,
                offset: 0
              })}
              className="bg-slate-700 hover:bg-slate-600 px-6 py-2 rounded font-semibold transition"
            >
              Reset Filters
            </button>
            <div className="flex gap-2 ml-auto">
              <button
                onClick={exportUrls}
                disabled={filteredResults.length === 0}
                className="bg-cyan-600 hover:bg-cyan-700 disabled:opacity-50 disabled:cursor-not-allowed px-4 py-2 rounded font-semibold transition flex items-center gap-2"
                title="Export full URLs to text file"
              >
                <DownloadIcon /> URLs ({filteredResults.length})
              </button>
              <button
                onClick={exportIps}
                disabled={filteredResults.length === 0}
                className="bg-teal-600 hover:bg-teal-700 disabled:opacity-50 disabled:cursor-not-allowed px-4 py-2 rounded font-semibold transition flex items-center gap-2"
                title="Export unique IPs to text file"
              >
                <DownloadIcon /> IPs ({[...new Set(filteredResults.map(r => r.ip))].length})
              </button>
              <button
                onClick={clearDatabase}
                className="bg-red-600 hover:bg-red-700 px-6 py-2 rounded font-semibold transition"
              >
                Clear Database
              </button>
            </div>
          </div>
        </div>

        {/* Pagination */}
        {totalCount > filters.limit && filters.limit > 0 && (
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

        {/* Results */}
        <div className="bg-slate-800/50 backdrop-blur-sm rounded-lg p-6 border border-slate-700">
          <h3 className="text-lg font-semibold mb-4">
            Results ({filteredResults.length} {filteredResults.length !== results.length ? `of ${results.length}` : ''})
          </h3>

          {loading ? (
            <div className="text-center py-12 text-slate-400">
              <div className="animate-spin inline-block">⏳</div>
              <p className="mt-2">Loading results...</p>
            </div>
          ) : filteredResults.length === 0 ? (
            <div className="text-center py-12 text-slate-400">
              No results found matching your filters.
            </div>
          ) : (
            <div className="space-y-3 max-h-[800px] overflow-y-auto">
              {filteredResults.map((result) => (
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
                        {result.category && (
                          <span className={`px-2 py-1 rounded text-xs border ${getCategoryColor(result.category)}`}>
                            {result.category.toUpperCase()}
                          </span>
                        )}
                        {result.has_default_creds && (
                          <span className="bg-green-500/20 text-green-400 px-2 py-1 rounded text-xs flex items-center gap-1 border border-green-500/30 font-bold">
                            <KeyIcon />
                            Default Creds
                          </span>
                        )}
                        {result.has_vulnerability && (
                          <span className="bg-red-500/20 text-red-400 px-2 py-1 rounded text-xs flex items-center gap-1 border border-red-500/30">
                            <AlertIcon />
                            Vulnerable
                          </span>
                        )}
                        {result.has_secrets && (
                          <span className="bg-purple-500/20 text-purple-400 px-2 py-1 rounded text-xs flex items-center gap-1 border border-purple-500/30 font-bold">
                            🔐 Secrets
                          </span>
                        )}
                      </div>
                      <div className="text-white font-semibold mb-1">{result.title || 'No title'}</div>
                      <div className="text-slate-400 text-sm">
                        Server: {result.server_info || 'Unknown'} | IP: {result.ip}
                      </div>
                      <div className="text-xs text-slate-500 mt-1">
                        Found: {new Date(result.created_at).toLocaleString()}
                      </div>

                      {selectedResult?.id === result.id && (
                        <div className="mt-4 space-y-3">
                          {/* Default Credentials */}
                          {result.default_credentials && result.default_credentials.length > 0 && (
                            <div className="bg-green-500/10 border border-green-500/30 rounded p-3">
                              <h4 className="text-sm font-bold text-green-400 mb-2">Default Credentials</h4>
                              {result.default_credentials.map((cred, idx) => (
                                <div key={idx} className="mb-2">
                                  <div className="font-mono text-sm">
                                    <span className="text-slate-400">User:</span> <span className="text-green-300">{cred.username}</span>
                                    {' / '}
                                    <span className="text-slate-400">Pass:</span> <span className="text-green-300">{cred.password || '(empty)'}</span>
                                  </div>
                                </div>
                              ))}
                            </div>
                          )}

                          {/* Vulnerabilities */}
                          {result.vulnerabilities && result.vulnerabilities.length > 0 && (
                            <div className="bg-red-500/10 border border-red-500/30 rounded p-3">
                              <h4 className="text-sm font-bold text-red-400 mb-2">Vulnerabilities</h4>
                              {result.vulnerabilities.map((vuln, idx) => (
                                <div key={idx} className="mb-2 text-xs">
                                  <span className="font-bold text-orange-400">[{vuln.severity}]</span>
                                  <span className="text-purple-300 ml-2">{vuln.cve}</span>
                                  <div className="text-slate-400 mt-1">{vuln.description}</div>
                                </div>
                              ))}
                            </div>
                          )}

                          {/* Secrets */}
                          {result.secrets && (
                            <div className="bg-purple-500/10 border border-purple-500/30 rounded p-3">
                              <h4 className="text-sm font-bold text-purple-400 mb-2">
                                Secrets Found ({result.secrets.total_secrets})
                              </h4>
                              {result.secrets.findings?.map((secret, idx) => (
                                <div key={idx} className="mb-2 text-xs">
                                  <span className="font-bold text-red-400">[{secret.severity}]</span>
                                  <span className="text-purple-300 ml-2">{secret.type}</span>
                                  <div className="font-mono text-slate-300 mt-1 break-all">{secret.value}</div>
                                </div>
                              ))}
                            </div>
                          )}

                          {/* Directory Listing */}
                          {result.directory_listing && (
                            <div className="bg-yellow-500/10 border border-yellow-500/30 rounded p-3">
                              <h4 className="text-sm font-bold text-yellow-400 mb-2">Directory Listing</h4>
                              <div className="text-xs text-slate-400">
                                {result.directory_listing.file_count} files found
                              </div>
                            </div>
                          )}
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

export default DatabaseQuery;
