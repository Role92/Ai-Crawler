import React, { useState, useEffect } from 'react';

const PasswordHashManager = () => {
  const [hashes, setHashes] = useState([]);
  const [summary, setSummary] = useState({ total: 0, cracked: 0, uncracked: 0, by_type: {} });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [crackingHashId, setCrackingHashId] = useState(null);
  const [plaintextInput, setPlaintextInput] = useState('');

  // Form state
  const [newHash, setNewHash] = useState({
    hash_type: 'sha512_crypt_hash',
    hash_value: '',
    username: '',
    notes: ''
  });

  // Filter state
  const [filterType, setFilterType] = useState('all');
  const [filterCracked, setFilterCracked] = useState('all');

  const hashTypeOptions = [
    { value: 'sha512_crypt_hash', label: 'SHA-512 Crypt ($6$)' },
    { value: 'sha256_crypt_hash', label: 'SHA-256 Crypt ($5$)' },
    { value: 'md5_crypt_hash', label: 'MD5 Crypt ($1$)' },
    { value: 'bcrypt_hash', label: 'Bcrypt ($2a$/$2b$)' },
    { value: 'blowfish_crypt_hash', label: 'Blowfish Crypt' },
    { value: 'argon2_hash', label: 'Argon2' },
    { value: 'yescrypt_hash', label: 'Yescrypt ($y$)' },
    { value: 'mysql_hash', label: 'MySQL' },
    { value: 'mssql_hash', label: 'MSSQL' },
    { value: 'postgres_md5_hash', label: 'PostgreSQL MD5' },
    { value: 'ntlm_hash', label: 'NTLM' },
    { value: 'phpass_hash', label: 'phpass (WordPress)' },
    { value: 'drupal_hash', label: 'Drupal' },
    { value: 'django_pbkdf2', label: 'Django PBKDF2' },
    { value: 'laravel_hash', label: 'Laravel' },
    { value: 'apr1_hash', label: 'APR1 (Apache)' },
    { value: 'md5_hash', label: 'MD5 (Plain)' },
    { value: 'sha1_hash', label: 'SHA1 (Plain)' },
    { value: 'sha256_hash', label: 'SHA256 (Plain)' },
    { value: 'other', label: 'Other' }
  ];

  // Hashcat mode mappings for common hash types
  const hashcatModes = {
    'sha512_crypt_hash': '1800',
    'sha256_crypt_hash': '7400',
    'md5_crypt_hash': '500',
    'bcrypt_hash': '3200',
    'blowfish_crypt_hash': '3200',
    'mysql_hash': '300',
    'ntlm_hash': '1000',
    'phpass_hash': '400',
    'drupal_hash': '7900',
    'md5_hash': '0',
    'sha1_hash': '100',
    'sha256_hash': '1400',
    'apr1_hash': '1600',
  };

  useEffect(() => {
    loadHashes();
  }, []);

  const loadHashes = async () => {
    try {
      const response = await fetch(`${window.location.protocol}//${window.location.hostname}/api/hashes`);
      const data = await response.json();
      setHashes(data.hashes || []);
      setSummary(data.summary || { total: 0, cracked: 0, uncracked: 0, by_type: {} });
    } catch (err) {
      setError('Failed to load password hashes');
    }
  };

  const addHash = async () => {
    if (!newHash.hash_value.trim()) {
      setError('Please enter a hash value');
      return;
    }

    setLoading(true);
    setError('');
    setSuccess('');

    try {
      const response = await fetch(`${window.location.protocol}//${window.location.hostname}/api/hashes/add`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newHash)
      });

      const data = await response.json();

      if (data.success) {
        setSuccess('Password hash added successfully');
        setNewHash({ hash_type: 'sha512_crypt_hash', hash_value: '', username: '', notes: '' });
        loadHashes();
      } else {
        setError(data.error || 'Failed to add hash');
      }
    } catch (err) {
      setError('Failed to add password hash');
    } finally {
      setLoading(false);
    }
  };

  const markCracked = async (hashId) => {
    if (!plaintextInput.trim()) {
      setError('Please enter the cracked plaintext');
      return;
    }

    try {
      const response = await fetch(`${window.location.protocol}//${window.location.hostname}/api/hashes/${hashId}/crack`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ plaintext: plaintextInput })
      });

      const data = await response.json();

      if (data.success) {
        setSuccess('Hash marked as cracked!');
        setPlaintextInput('');
        setCrackingHashId(null);
        loadHashes();
      } else {
        setError(data.error || 'Failed to update hash');
      }
    } catch (err) {
      setError('Failed to mark hash as cracked');
    }
  };

  const deleteHash = async (hashId) => {
    if (!window.confirm('Delete this password hash?')) return;

    try {
      await fetch(`${window.location.protocol}//${window.location.hostname}/api/hashes/${hashId}`, {
        method: 'DELETE'
      });
      loadHashes();
      setSuccess('Hash deleted');
    } catch (err) {
      setError('Failed to delete hash');
    }
  };

  const copyHash = async (hashValue) => {
    try {
      await navigator.clipboard.writeText(hashValue);
      setSuccess('Hash copied to clipboard!');
      setTimeout(() => setSuccess(''), 2000);
    } catch (err) {
      const textArea = document.createElement('textarea');
      textArea.value = hashValue;
      document.body.appendChild(textArea);
      textArea.select();
      document.execCommand('copy');
      document.body.removeChild(textArea);
      setSuccess('Hash copied to clipboard!');
      setTimeout(() => setSuccess(''), 2000);
    }
  };

  const exportHashes = async () => {
    try {
      const typeParam = filterType !== 'all' ? `?hash_type=${filterType}` : '';
      const response = await fetch(`${window.location.protocol}//${window.location.hostname}/api/hashes/export${typeParam}`);
      const data = await response.json();

      if (data.success && data.data) {
        // Create downloadable file
        const blob = new Blob([data.data], { type: 'text/plain' });
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `hashes_${filterType === 'all' ? 'all' : filterType}.txt`;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        document.body.removeChild(a);
        setSuccess('Hashes exported!');
      }
    } catch (err) {
      setError('Failed to export hashes');
    }
  };

  const getCrackedBadge = (hash) => {
    if (hash.is_cracked === 1 || hash.is_cracked === true) {
      return (
        <span className="px-2 py-1 text-xs rounded bg-green-600/30 text-green-300 border border-green-500/50">
          Cracked
        </span>
      );
    } else {
      return (
        <span className="px-2 py-1 text-xs rounded bg-orange-600/30 text-orange-300 border border-orange-500/50">
          Not Cracked
        </span>
      );
    }
  };

  const filteredHashes = hashes.filter(hash => {
    if (filterType !== 'all' && hash.hash_type !== filterType) return false;
    if (filterCracked === 'cracked' && hash.is_cracked !== 1) return false;
    if (filterCracked === 'uncracked' && hash.is_cracked !== 0) return false;
    return true;
  });

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900 p-6">
      <div className="max-w-7xl mx-auto">
        <div className="mb-6">
          <h1 className="text-3xl font-bold text-white mb-2">#️⃣ Password Hash Manager</h1>
          <p className="text-slate-400">Store and track password hashes found during scans</p>
        </div>

        {error && (
          <div className="mb-4 p-4 bg-red-900/50 border border-red-500 rounded text-red-200">
            {error}
            <button onClick={() => setError('')} className="float-right text-red-300 hover:text-white">x</button>
          </div>
        )}

        {success && (
          <div className="mb-4 p-4 bg-green-900/50 border border-green-500 rounded text-green-200">
            {success}
            <button onClick={() => setSuccess('')} className="float-right text-green-300 hover:text-white">x</button>
          </div>
        )}

        {/* Summary Cards */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
          <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-4">
            <div className="text-3xl font-bold text-white">{summary.total}</div>
            <div className="text-sm text-slate-400">Total Hashes</div>
          </div>
          <div className="bg-green-900/30 border border-green-700/50 rounded-lg p-4">
            <div className="text-3xl font-bold text-green-300">{summary.cracked}</div>
            <div className="text-sm text-green-400">Cracked</div>
          </div>
          <div className="bg-orange-900/30 border border-orange-700/50 rounded-lg p-4">
            <div className="text-3xl font-bold text-orange-300">{summary.uncracked}</div>
            <div className="text-sm text-orange-400">Not Cracked</div>
          </div>
          <div className="bg-purple-900/30 border border-purple-700/50 rounded-lg p-4">
            <div className="text-3xl font-bold text-purple-300">{Object.keys(summary.by_type || {}).length}</div>
            <div className="text-sm text-purple-400">Hash Types</div>
          </div>
        </div>

        {/* Add Hash Form */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6 mb-6">
          <h2 className="text-xl font-semibold text-white mb-4">Add New Password Hash</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-sm text-slate-400 mb-2">Hash Type</label>
              <select
                value={newHash.hash_type}
                onChange={(e) => setNewHash({ ...newHash, hash_type: e.target.value })}
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white focus:outline-none focus:border-purple-500"
              >
                {hashTypeOptions.map(opt => (
                  <option key={opt.value} value={opt.value}>{opt.label}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-sm text-slate-400 mb-2">Username (optional)</label>
              <input
                type="text"
                value={newHash.username}
                onChange={(e) => setNewHash({ ...newHash, username: e.target.value })}
                placeholder="root, admin, user..."
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white focus:outline-none focus:border-purple-500"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-sm text-slate-400 mb-2">Hash Value</label>
              <input
                type="text"
                value={newHash.hash_value}
                onChange={(e) => setNewHash({ ...newHash, hash_value: e.target.value })}
                placeholder="$6$rounds=5000$salt$hash..."
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white font-mono text-sm focus:outline-none focus:border-purple-500"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-sm text-slate-400 mb-2">Notes (optional)</label>
              <input
                type="text"
                value={newHash.notes}
                onChange={(e) => setNewHash({ ...newHash, notes: e.target.value })}
                placeholder="Found in /etc/shadow on 192.168.1.1"
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white focus:outline-none focus:border-purple-500"
              />
            </div>
          </div>
          <button
            onClick={addHash}
            disabled={loading}
            className="mt-4 px-6 py-2 bg-purple-600 hover:bg-purple-700 disabled:bg-slate-600 text-white rounded font-medium transition"
          >
            {loading ? 'Adding...' : 'Add Hash'}
          </button>
        </div>

        {/* Filters and Export */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-4 mb-6">
          <div className="flex flex-wrap gap-4 items-center justify-between">
            <div className="flex flex-wrap gap-4 items-center">
              <div>
                <label className="text-sm text-slate-400 mr-2">Type:</label>
                <select
                  value={filterType}
                  onChange={(e) => setFilterType(e.target.value)}
                  className="bg-slate-900/50 border border-slate-600 rounded px-3 py-1 text-white text-sm"
                >
                  <option value="all">All Types</option>
                  {hashTypeOptions.map(opt => (
                    <option key={opt.value} value={opt.value}>{opt.label}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="text-sm text-slate-400 mr-2">Status:</label>
                <select
                  value={filterCracked}
                  onChange={(e) => setFilterCracked(e.target.value)}
                  className="bg-slate-900/50 border border-slate-600 rounded px-3 py-1 text-white text-sm"
                >
                  <option value="all">All</option>
                  <option value="cracked">Cracked Only</option>
                  <option value="uncracked">Not Cracked Only</option>
                </select>
              </div>
              <div className="text-sm text-slate-400">
                Showing {filteredHashes.length} of {hashes.length} hashes
              </div>
            </div>
            <button
              onClick={exportHashes}
              className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded font-medium text-sm transition"
            >
              Export for Cracking
            </button>
          </div>
        </div>

        {/* Hashes List */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6">
          <h2 className="text-xl font-semibold text-white mb-4">
            Stored Password Hashes ({filteredHashes.length})
          </h2>

          {filteredHashes.length === 0 ? (
            <div className="text-center text-slate-400 py-12">
              No password hashes found. Add one above or wait for the scanner to find some.
            </div>
          ) : (
            <div className="space-y-3">
              {filteredHashes.map((hash) => (
                <div
                  key={hash.id}
                  className="bg-slate-900/50 border border-slate-700 rounded-lg p-4 hover:border-purple-500/50 transition"
                >
                  <div className="flex items-start justify-between">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-3 mb-2 flex-wrap">
                        <span className="px-2 py-1 text-xs rounded bg-blue-600/30 text-blue-300 border border-blue-500/50 uppercase">
                          {hash.hash_type.replace(/_/g, ' ')}
                        </span>
                        {getCrackedBadge(hash)}
                        {hash.username && (
                          <span className="text-yellow-300 font-medium">
                            User: {hash.username}
                          </span>
                        )}
                        {hashcatModes[hash.hash_type] && (
                          <span className="text-xs text-slate-500">
                            Hashcat: -m {hashcatModes[hash.hash_type]}
                          </span>
                        )}
                      </div>

                      <div
                        className="font-mono text-sm text-slate-300 mb-2 break-all cursor-pointer hover:text-white"
                        onClick={() => copyHash(hash.hash_value_full || hash.hash_value)}
                        title="Click to copy full hash"
                      >
                        {hash.hash_value_masked || hash.hash_value}
                      </div>

                      {hash.is_cracked === 1 && hash.plaintext && (
                        <div className="mb-2 p-2 bg-green-900/20 border border-green-700/30 rounded">
                          <span className="text-green-400 text-sm">Plaintext: </span>
                          <span className="text-green-200 font-mono">{hash.plaintext}</span>
                        </div>
                      )}

                      <div className="flex flex-wrap gap-4 text-xs text-slate-500">
                        {hash.source && <span>Source: {hash.source}</span>}
                        {hash.found_at && (
                          <span>
                            Found at: <a href={hash.found_at} target="_blank" rel="noopener noreferrer" className="text-purple-400 hover:underline">{hash.found_at}</a>
                          </span>
                        )}
                        {hash.added_at && <span>Added: {new Date(hash.added_at).toLocaleString()}</span>}
                        {hash.notes && <span className="text-slate-400">Note: {hash.notes}</span>}
                      </div>
                    </div>

                    <div className="flex flex-col gap-2 ml-4">
                      <button
                        onClick={() => copyHash(hash.hash_value_full || hash.hash_value)}
                        className="px-3 py-1 bg-slate-700 hover:bg-slate-600 text-white rounded text-xs transition"
                        title="Copy full hash"
                      >
                        Copy
                      </button>
                      {hash.is_cracked !== 1 && (
                        <button
                          onClick={() => setCrackingHashId(crackingHashId === hash.id ? null : hash.id)}
                          className="px-3 py-1 bg-green-700 hover:bg-green-600 text-white rounded text-xs transition"
                        >
                          {crackingHashId === hash.id ? 'Cancel' : 'Cracked?'}
                        </button>
                      )}
                      <button
                        onClick={() => deleteHash(hash.id)}
                        className="px-3 py-1 bg-red-700 hover:bg-red-600 text-white rounded text-xs transition"
                      >
                        Delete
                      </button>
                    </div>
                  </div>

                  {/* Mark as cracked form */}
                  {crackingHashId === hash.id && (
                    <div className="mt-4 p-3 bg-slate-800/50 border border-slate-600 rounded">
                      <div className="flex gap-2">
                        <input
                          type="text"
                          value={plaintextInput}
                          onChange={(e) => setPlaintextInput(e.target.value)}
                          placeholder="Enter cracked plaintext..."
                          className="flex-1 bg-slate-900/50 border border-slate-600 rounded px-3 py-2 text-white font-mono text-sm focus:outline-none focus:border-green-500"
                        />
                        <button
                          onClick={() => markCracked(hash.id)}
                          className="px-4 py-2 bg-green-600 hover:bg-green-700 text-white rounded font-medium text-sm transition"
                        >
                          Save
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Hash Types Summary */}
        {Object.keys(summary.by_type || {}).length > 0 && (
          <div className="mt-6 bg-slate-800/50 border border-slate-700 rounded-lg p-6">
            <h2 className="text-xl font-semibold text-white mb-4">Hash Types Breakdown</h2>
            <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3">
              {Object.entries(summary.by_type).map(([type, stats]) => (
                <div key={type} className="bg-slate-900/50 border border-slate-700 rounded p-3">
                  <div className="text-xs text-slate-400 uppercase truncate mb-1" title={type}>
                    {type.replace(/_/g, ' ')}
                  </div>
                  <div className="text-lg font-bold text-white">{stats.total}</div>
                  <div className="text-xs">
                    <span className="text-green-400">{stats.cracked} cracked</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default PasswordHashManager;
