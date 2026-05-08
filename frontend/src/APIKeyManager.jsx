import React, { useState, useEffect } from 'react';
import { useToast } from './Toast';

const APIKeyManager = () => {
  const [keys, setKeys] = useState([]);
  const [summary, setSummary] = useState({ total: 0, valid: 0, invalid: 0, untested: 0, by_type: {} });
  const [supportedTypes, setSupportedTypes] = useState([]);
  const [loading, setLoading] = useState(false);
  const [testingKeyId, setTestingKeyId] = useState(null);
  const [detectingKeyId, setDetectingKeyId] = useState(null);
  const [purging, setPurging] = useState(false);
  const [expandedResult, setExpandedResult] = useState(null);
  const { showError, showSuccess, ToastContainer } = useToast();

  const [newKey, setNewKey] = useState({ key_type: 'openai', key_value: '', key_name: '', notes: '' });
  const [filterType, setFilterType] = useState('all');
  const [filterValid, setFilterValid] = useState('all');

  const keyTypeOptions = [
    { value: 'openai', label: 'OpenAI' },
    { value: 'anthropic', label: 'Anthropic (Claude)' },
    { value: 'stripe', label: 'Stripe' },
    { value: 'github', label: 'GitHub' },
    { value: 'huggingface', label: 'HuggingFace' },
    { value: 'sendgrid', label: 'SendGrid' },
    { value: 'aws', label: 'AWS' },
    { value: 'google', label: 'Google Cloud' },
    { value: 'azure', label: 'Azure' },
    { value: 'telegram', label: 'Telegram Bot' },
    { value: 'discord', label: 'Discord' },
    { value: 'slack', label: 'Slack' },
    { value: 'twilio', label: 'Twilio' },
    { value: 'ngrok', label: 'ngrok' },
    { value: 'auto', label: 'Auto-Detect (test all)' },
    { value: 'other', label: 'Other' }
  ];

  useEffect(() => { loadKeys(); }, []);

  const loadKeys = async () => {
    try {
      const response = await fetch('/api/apikeys');
      const data = await response.json();
      setKeys(data.keys || []);
      setSummary(data.summary || { total: 0, valid: 0, invalid: 0, untested: 0, by_type: {} });
      setSupportedTypes(data.supported_test_types || []);
    } catch {
      showError('Failed to load API keys');
    }
  };

  const addKey = async () => {
    if (!newKey.key_value.trim()) { showError('Please enter an API key value'); return; }
    setLoading(true);
    try {
      const r = await fetch('/api/apikeys/add', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newKey)
      });
      const data = await r.json();
      if (data.success) {
        showSuccess('API key added successfully');
        setNewKey({ key_type: 'openai', key_value: '', key_name: '', notes: '' });
        loadKeys();
      } else {
        showError(data.error || 'Failed to add API key');
      }
    } catch { showError('Failed to add API key'); }
    finally { setLoading(false); }
  };

  const testKey = async (keyId) => {
    setTestingKeyId(keyId);
    try {
      const r = await fetch(`/api/apikeys/${keyId}/test`, { method: 'POST' });
      const data = await r.json();
      if (data.success) {
        const result = data.test_result;
        if (result.valid === true) {
          showSuccess(`Key is VALID!`);
        } else if (result.valid === false) {
          showError(`Key is INVALID: ${result.error}`);
        } else {
          showError(`Could not determine validity: ${result.error}`);
        }
        // Always expand to show full response
        setExpandedResult(keyId);
        loadKeys();
      } else {
        showError(data.error || 'Failed to test API key');
      }
    } catch { showError('Failed to test API key'); }
    finally { setTestingKeyId(null); }
  };

  const purgeInvalid = async () => {
    if (!window.confirm('Test all untested keys and delete every invalid key. Continue?')) return;
    setPurging(true);
    try {
      const r = await fetch('/api/apikeys/purge-invalid', { method: 'POST' });
      const data = await r.json();
      showSuccess(`Purge done – tested: ${data.tested}, deleted: ${data.deleted}`);
      loadKeys();
    } catch { showError('Purge failed'); }
    finally { setPurging(false); }
  };

  const deleteKey = async (keyId) => {
    if (!window.confirm('Delete this API key?')) return;
    try {
      await fetch(`/api/apikeys/${keyId}`, { method: 'DELETE' });
      loadKeys();
      showSuccess('API key deleted');
    } catch { showError('Failed to delete API key'); }
  };

  const autoDetectKey = async (keyId) => {
    setDetectingKeyId(keyId);
    try {
      const r = await fetch(`/api/apikeys/${keyId}/auto-detect`, { method: 'POST' });
      const data = await r.json();
      if (data.detected_type) {
        showSuccess(`Detected: ${data.detected_type.toUpperCase()} – Valid!`);
        setExpandedResult(keyId);
      } else {
        showError(`Could not detect key type. Tested: ${(data.tested || []).join(', ')}`);
      }
      loadKeys();
    } catch { showError('Failed to auto-detect key type'); }
    finally { setDetectingKeyId(null); }
  };

  const copyKey = async (keyValue) => {
    try {
      await navigator.clipboard.writeText(keyValue);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = keyValue;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    showSuccess('API key copied to clipboard!');
  };

  const getValidityBadge = (key) => {
    if (key.is_valid === null || key.is_valid === undefined)
      return <span className="px-2 py-1 text-xs rounded bg-gray-600/50 text-gray-300 border border-gray-500/50">Untested</span>;
    if (key.is_valid === 1 || key.is_valid === true)
      return <span className="px-2 py-1 text-xs rounded bg-green-600/30 text-green-300 border border-green-500/50">Valid</span>;
    return <span className="px-2 py-1 text-xs rounded bg-red-600/30 text-red-300 border border-red-500/50">Invalid</span>;
  };

  const canTestKey = (keyType) =>
    supportedTypes.includes(keyType) ||
    supportedTypes.includes(keyType.replace('_api_key', '').replace('_token', ''));

  const filteredKeys = keys.filter(key => {
    if (filterType !== 'all' && key.key_type !== filterType) return false;
    if (filterValid === 'valid'    && key.is_valid !== 1)    return false;
    if (filterValid === 'invalid'  && key.is_valid !== 0)    return false;
    if (filterValid === 'untested' && key.is_valid !== null) return false;
    return true;
  });

  return (
    <div className="text-white p-6">
      <ToastContainer />
      <div className="max-w-7xl mx-auto">

        {/* Header */}
        <div className="flex items-center justify-between mb-6 flex-wrap gap-3">
          <div>
            <h1 className="text-3xl font-bold text-white mb-1">🔑 API Key Manager</h1>
            <p className="text-slate-400">Store, test, and manage API keys found during scans</p>
          </div>
          <button
            onClick={purgeInvalid}
            disabled={purging}
            className="px-5 py-2 bg-red-700 hover:bg-red-600 disabled:bg-slate-600 text-white rounded-lg font-semibold transition flex items-center gap-2"
            title="Test all untested keys and delete every invalid key"
          >
            {purging ? '⏳ Purging…' : '🗑️ Purge Invalid'}
          </button>
        </div>

        {/* Summary Cards */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
          <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-4">
            <div className="text-3xl font-bold text-white">{summary.total}</div>
            <div className="text-sm text-slate-400">Total Keys</div>
          </div>
          <div className="bg-green-900/30 border border-green-700/50 rounded-lg p-4">
            <div className="text-3xl font-bold text-green-300">{summary.valid}</div>
            <div className="text-sm text-green-400">Valid</div>
          </div>
          <div className="bg-red-900/30 border border-red-700/50 rounded-lg p-4">
            <div className="text-3xl font-bold text-red-300">{summary.invalid}</div>
            <div className="text-sm text-red-400">Invalid</div>
          </div>
          <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
            <div className="text-3xl font-bold text-gray-300">{summary.untested}</div>
            <div className="text-sm text-gray-400">Untested</div>
          </div>
        </div>

        {/* Add Key Form */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6 mb-6">
          <h2 className="text-xl font-semibold text-white mb-4">Add New API Key</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-sm text-slate-400 mb-2">Key Type</label>
              <select value={newKey.key_type} onChange={e => setNewKey({ ...newKey, key_type: e.target.value })}
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white focus:outline-none focus:border-purple-500">
                {keyTypeOptions.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
              </select>
            </div>
            <div>
              <label className="block text-sm text-slate-400 mb-2">Name (optional)</label>
              <input type="text" value={newKey.key_name} onChange={e => setNewKey({ ...newKey, key_name: e.target.value })}
                placeholder="My OpenAI Key"
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white focus:outline-none focus:border-purple-500" />
            </div>
            <div className="md:col-span-2">
              <label className="block text-sm text-slate-400 mb-2">API Key Value</label>
              <input type="text" value={newKey.key_value} onChange={e => setNewKey({ ...newKey, key_value: e.target.value })}
                placeholder="sk-proj-..."
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white font-mono focus:outline-none focus:border-purple-500" />
            </div>
            <div className="md:col-span-2">
              <label className="block text-sm text-slate-400 mb-2">Notes (optional)</label>
              <input type="text" value={newKey.notes} onChange={e => setNewKey({ ...newKey, notes: e.target.value })}
                placeholder="Found on example.com"
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white focus:outline-none focus:border-purple-500" />
            </div>
          </div>
          <button onClick={addKey} disabled={loading}
            className="mt-4 px-6 py-2 bg-purple-600 hover:bg-purple-700 disabled:bg-slate-600 text-white rounded font-medium transition">
            {loading ? 'Adding…' : 'Add API Key'}
          </button>
        </div>

        {/* Filters */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-4 mb-6">
          <div className="flex flex-wrap gap-4 items-center">
            <div>
              <label className="text-sm text-slate-400 mr-2">Type:</label>
              <select value={filterType} onChange={e => setFilterType(e.target.value)}
                className="bg-slate-900/50 border border-slate-600 rounded px-3 py-1 text-white text-sm">
                <option value="all">All Types</option>
                {keyTypeOptions.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
              </select>
            </div>
            <div>
              <label className="text-sm text-slate-400 mr-2">Status:</label>
              <select value={filterValid} onChange={e => setFilterValid(e.target.value)}
                className="bg-slate-900/50 border border-slate-600 rounded px-3 py-1 text-white text-sm">
                <option value="all">All</option>
                <option value="valid">Valid Only</option>
                <option value="invalid">Invalid Only</option>
                <option value="untested">Untested Only</option>
              </select>
            </div>
            <div className="text-sm text-slate-400">Showing {filteredKeys.length} of {keys.length} keys</div>
          </div>
        </div>

        {/* Keys List */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6">
          <h2 className="text-xl font-semibold text-white mb-4">Stored API Keys ({filteredKeys.length})</h2>

          {filteredKeys.length === 0 ? (
            <div className="text-center text-slate-400 py-12">No API keys found. Add one above to get started.</div>
          ) : (
            <div className="space-y-3">
              {filteredKeys.map(key => (
                <div key={key.id} className="bg-slate-900/50 border border-slate-700 rounded-lg p-4 hover:border-purple-500/50 transition">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-3 mb-2 flex-wrap">
                        <span className="px-2 py-1 text-xs rounded bg-purple-600/30 text-purple-300 border border-purple-500/50 uppercase">{key.key_type}</span>
                        {getValidityBadge(key)}
                        {key.key_name && <span className="text-white font-medium">{key.key_name}</span>}
                      </div>
                      <div className="font-mono text-sm text-slate-400 mb-2">
                        {key.key_value_masked || (key.key_value?.substring(0, 20) + '…')}
                      </div>
                      {key.notes && <div className="text-xs text-slate-500 mb-1">Note: {key.notes}</div>}
                      <div className="text-xs text-slate-600">
                        Added: {new Date(key.added_at).toLocaleString()}
                        {key.last_tested && ` | Tested: ${new Date(key.last_tested).toLocaleString()}`}
                      </div>
                    </div>

                    <div className="flex gap-2 flex-wrap shrink-0">
                      <button onClick={() => copyKey(key.key_value_full || key.key_value)}
                        className="px-3 py-1 text-sm bg-green-600 hover:bg-green-700 text-white rounded transition">
                        📋 Copy
                      </button>
                      {canTestKey(key.key_type) && (
                        <button onClick={() => testKey(key.id)} disabled={testingKeyId === key.id}
                          className="px-3 py-1 text-sm bg-blue-600 hover:bg-blue-700 disabled:bg-slate-600 text-white rounded transition">
                          {testingKeyId === key.id ? 'Testing…' : 'Test'}
                        </button>
                      )}
                      <button onClick={() => autoDetectKey(key.id)} disabled={detectingKeyId === key.id}
                        className="px-3 py-1 text-sm bg-yellow-600 hover:bg-yellow-700 disabled:bg-slate-600 text-white rounded transition"
                        title="Test key against all known APIs">
                        {detectingKeyId === key.id ? 'Detecting…' : 'Detect'}
                      </button>
                      <button onClick={() => deleteKey(key.id)}
                        className="px-3 py-1 text-sm bg-red-600/50 hover:bg-red-600 text-red-200 rounded transition">
                        Delete
                      </button>
                    </div>
                  </div>

                  {/* Full test result – always show if present, toggle with click */}
                  {key.test_result && (
                    <div className="mt-3">
                      <button
                        onClick={() => setExpandedResult(expandedResult === key.id ? null : key.id)}
                        className="text-xs text-slate-500 hover:text-slate-300 transition flex items-center gap-1"
                      >
                        {expandedResult === key.id ? '▲ hide response' : '▼ show response'}
                      </button>
                      {expandedResult === key.id && (
                        <pre className="mt-2 bg-slate-950 border border-slate-700 rounded p-3 text-xs text-green-300 font-mono overflow-x-auto max-h-64 overflow-y-auto whitespace-pre-wrap break-all">
                          {JSON.stringify(key.test_result, null, 2)}
                        </pre>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Supported Types */}
        <div className="mt-6 p-4 bg-slate-800/30 border border-slate-700/50 rounded-lg">
          <h3 className="text-sm font-semibold text-slate-300 mb-2">Supported Key Types for Testing</h3>
          <div className="flex flex-wrap gap-2">
            {supportedTypes.map(t => (
              <span key={t} className="px-2 py-1 text-xs bg-blue-900/30 text-blue-300 rounded">{t}</span>
            ))}
          </div>
          <p className="text-xs text-slate-500 mt-2">
            Keys of these types can be tested for validity. Other key types will be stored but cannot be automatically tested.
          </p>
        </div>
      </div>
    </div>
  );
};

export default APIKeyManager;
