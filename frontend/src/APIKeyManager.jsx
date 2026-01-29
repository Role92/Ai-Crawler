import React, { useState, useEffect } from 'react';

const APIKeyManager = () => {
  const [keys, setKeys] = useState([]);
  const [summary, setSummary] = useState({ total: 0, valid: 0, invalid: 0, untested: 0, by_type: {} });
  const [supportedTypes, setSupportedTypes] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [testingKeyId, setTestingKeyId] = useState(null);
  const [detectingKeyId, setDetectingKeyId] = useState(null);

  // Form state
  const [newKey, setNewKey] = useState({
    key_type: 'openai',
    key_value: '',
    key_name: '',
    notes: ''
  });

  // Filter state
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

  useEffect(() => {
    loadKeys();
  }, []);

  const loadKeys = async () => {
    try {
      const response = await fetch('/api/apikeys');
      const data = await response.json();
      setKeys(data.keys || []);
      setSummary(data.summary || { total: 0, valid: 0, invalid: 0, untested: 0, by_type: {} });
      setSupportedTypes(data.supported_test_types || []);
    } catch (err) {
      setError('Failed to load API keys');
    }
  };

  const addKey = async () => {
    if (!newKey.key_value.trim()) {
      setError('Please enter an API key value');
      return;
    }

    setLoading(true);
    setError('');
    setSuccess('');

    try {
      const response = await fetch('/api/apikeys/add', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newKey)
      });

      const data = await response.json();

      if (data.success) {
        setSuccess('API key added successfully');
        setNewKey({ key_type: 'openai', key_value: '', key_name: '', notes: '' });
        loadKeys();
      } else {
        setError(data.error || 'Failed to add API key');
      }
    } catch (err) {
      setError('Failed to add API key');
    } finally {
      setLoading(false);
    }
  };

  const testKey = async (keyId) => {
    setTestingKeyId(keyId);
    setError('');
    setSuccess('');

    try {
      const response = await fetch(`/api/apikeys/${keyId}/test`, {
        method: 'POST'
      });

      const data = await response.json();

      if (data.success) {
        const result = data.test_result;
        if (result.valid === true) {
          setSuccess(`Key is VALID! ${result.info ? JSON.stringify(result.info).substring(0, 100) : ''}`);
        } else if (result.valid === false) {
          setError(`Key is INVALID: ${result.error}`);
        } else {
          setError(`Could not determine validity: ${result.error}`);
        }
        loadKeys();
      } else {
        setError(data.error || 'Failed to test API key');
      }
    } catch (err) {
      setError('Failed to test API key');
    } finally {
      setTestingKeyId(null);
    }
  };

  const deleteKey = async (keyId) => {
    if (!window.confirm('Delete this API key?')) return;

    try {
      await fetch(`/api/apikeys/${keyId}`, {
        method: 'DELETE'
      });
      loadKeys();
      setSuccess('API key deleted');
    } catch (err) {
      setError('Failed to delete API key');
    }
  };

  const autoDetectKey = async (keyId) => {
    setDetectingKeyId(keyId);
    setError('');
    setSuccess('');

    try {
      const response = await fetch(`/api/apikeys/${keyId}/auto-detect`, {
        method: 'POST'
      });

      const data = await response.json();

      if (data.detected_type) {
        setSuccess(`Key detected as: ${data.detected_type.toUpperCase()} - Valid!`);
      } else {
        setError(`Could not detect key type. Tested: ${(data.tested || []).join(', ')}`);
      }
      loadKeys();
    } catch (err) {
      setError('Failed to auto-detect key type');
    } finally {
      setDetectingKeyId(null);
    }
  };

  const copyKey = async (keyValue) => {
    try {
      await navigator.clipboard.writeText(keyValue);
      setSuccess('API key copied to clipboard!');
      setTimeout(() => setSuccess(''), 2000);
    } catch (err) {
      // Fallback for older browsers
      const textArea = document.createElement('textarea');
      textArea.value = keyValue;
      document.body.appendChild(textArea);
      textArea.select();
      document.execCommand('copy');
      document.body.removeChild(textArea);
      setSuccess('API key copied to clipboard!');
      setTimeout(() => setSuccess(''), 2000);
    }
  };

  const getValidityBadge = (key) => {
    if (key.is_valid === null || key.is_valid === undefined) {
      return (
        <span className="px-2 py-1 text-xs rounded bg-gray-600/50 text-gray-300 border border-gray-500/50">
          Untested
        </span>
      );
    } else if (key.is_valid === 1 || key.is_valid === true) {
      return (
        <span className="px-2 py-1 text-xs rounded bg-green-600/30 text-green-300 border border-green-500/50">
          Valid
        </span>
      );
    } else {
      return (
        <span className="px-2 py-1 text-xs rounded bg-red-600/30 text-red-300 border border-red-500/50">
          Invalid
        </span>
      );
    }
  };

  const canTestKey = (keyType) => {
    return supportedTypes.includes(keyType) ||
           supportedTypes.includes(keyType.replace('_api_key', '').replace('_token', ''));
  };

  const filteredKeys = keys.filter(key => {
    if (filterType !== 'all' && key.key_type !== filterType) return false;
    if (filterValid === 'valid' && key.is_valid !== 1) return false;
    if (filterValid === 'invalid' && key.is_valid !== 0) return false;
    if (filterValid === 'untested' && key.is_valid !== null) return false;
    return true;
  });

  return (
    <div className="text-white p-6">
      <div className="max-w-7xl mx-auto">
        <div className="mb-6">
          <h1 className="text-3xl font-bold text-white mb-2">🔑 API Key Manager</h1>
          <p className="text-slate-400">Store, test, and manage API keys found during scans</p>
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
              <select
                value={newKey.key_type}
                onChange={(e) => setNewKey({ ...newKey, key_type: e.target.value })}
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white focus:outline-none focus:border-purple-500"
              >
                {keyTypeOptions.map(opt => (
                  <option key={opt.value} value={opt.value}>{opt.label}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-sm text-slate-400 mb-2">Name (optional)</label>
              <input
                type="text"
                value={newKey.key_name}
                onChange={(e) => setNewKey({ ...newKey, key_name: e.target.value })}
                placeholder="My OpenAI Key"
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white focus:outline-none focus:border-purple-500"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-sm text-slate-400 mb-2">API Key Value</label>
              <input
                type="text"
                value={newKey.key_value}
                onChange={(e) => setNewKey({ ...newKey, key_value: e.target.value })}
                placeholder="sk-proj-..."
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white font-mono focus:outline-none focus:border-purple-500"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-sm text-slate-400 mb-2">Notes (optional)</label>
              <input
                type="text"
                value={newKey.notes}
                onChange={(e) => setNewKey({ ...newKey, notes: e.target.value })}
                placeholder="Found on example.com"
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white focus:outline-none focus:border-purple-500"
              />
            </div>
          </div>
          <button
            onClick={addKey}
            disabled={loading}
            className="mt-4 px-6 py-2 bg-purple-600 hover:bg-purple-700 disabled:bg-slate-600 text-white rounded font-medium transition"
          >
            {loading ? 'Adding...' : 'Add API Key'}
          </button>
        </div>

        {/* Filters */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-4 mb-6">
          <div className="flex flex-wrap gap-4 items-center">
            <div>
              <label className="text-sm text-slate-400 mr-2">Type:</label>
              <select
                value={filterType}
                onChange={(e) => setFilterType(e.target.value)}
                className="bg-slate-900/50 border border-slate-600 rounded px-3 py-1 text-white text-sm"
              >
                <option value="all">All Types</option>
                {keyTypeOptions.map(opt => (
                  <option key={opt.value} value={opt.value}>{opt.label}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="text-sm text-slate-400 mr-2">Status:</label>
              <select
                value={filterValid}
                onChange={(e) => setFilterValid(e.target.value)}
                className="bg-slate-900/50 border border-slate-600 rounded px-3 py-1 text-white text-sm"
              >
                <option value="all">All</option>
                <option value="valid">Valid Only</option>
                <option value="invalid">Invalid Only</option>
                <option value="untested">Untested Only</option>
              </select>
            </div>
            <div className="text-sm text-slate-400">
              Showing {filteredKeys.length} of {keys.length} keys
            </div>
          </div>
        </div>

        {/* Keys List */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6">
          <h2 className="text-xl font-semibold text-white mb-4">
            Stored API Keys ({filteredKeys.length})
          </h2>

          {filteredKeys.length === 0 ? (
            <div className="text-center text-slate-400 py-12">
              No API keys found. Add one above to get started.
            </div>
          ) : (
            <div className="space-y-3">
              {filteredKeys.map((key) => (
                <div
                  key={key.id}
                  className="bg-slate-900/50 border border-slate-700 rounded-lg p-4 hover:border-purple-500/50 transition"
                >
                  <div className="flex items-start justify-between">
                    <div className="flex-1">
                      <div className="flex items-center gap-3 mb-2">
                        <span className="px-2 py-1 text-xs rounded bg-purple-600/30 text-purple-300 border border-purple-500/50 uppercase">
                          {key.key_type}
                        </span>
                        {getValidityBadge(key)}
                        {key.key_name && (
                          <span className="text-white font-medium">{key.key_name}</span>
                        )}
                      </div>

                      <div className="font-mono text-sm text-slate-400 mb-2">
                        {key.key_value_masked || key.key_value?.substring(0, 20) + '...'}
                      </div>

                      {key.test_result && key.test_result.info && (
                        <div className="text-xs text-slate-500 mb-2">
                          {JSON.stringify(key.test_result.info).substring(0, 150)}
                          {JSON.stringify(key.test_result.info).length > 150 ? '...' : ''}
                        </div>
                      )}

                      {key.notes && (
                        <div className="text-xs text-slate-500">
                          Note: {key.notes}
                        </div>
                      )}

                      <div className="text-xs text-slate-600 mt-2">
                        Added: {new Date(key.added_at).toLocaleString()}
                        {key.last_tested && ` | Tested: ${new Date(key.last_tested).toLocaleString()}`}
                      </div>
                    </div>

                    <div className="flex gap-2 ml-4">
                      <button
                        onClick={() => copyKey(key.key_value_full || key.key_value)}
                        className="px-3 py-1 text-sm bg-green-600 hover:bg-green-700 text-white rounded transition flex items-center gap-1"
                        title="Copy API key to clipboard"
                      >
                        <span>📋</span> Copy
                      </button>
                      {canTestKey(key.key_type) && (
                        <button
                          onClick={() => testKey(key.id)}
                          disabled={testingKeyId === key.id}
                          className="px-3 py-1 text-sm bg-blue-600 hover:bg-blue-700 disabled:bg-slate-600 text-white rounded transition"
                        >
                          {testingKeyId === key.id ? 'Testing...' : 'Test'}
                        </button>
                      )}
                      <button
                        onClick={() => autoDetectKey(key.id)}
                        disabled={detectingKeyId === key.id}
                        className="px-3 py-1 text-sm bg-yellow-600 hover:bg-yellow-700 disabled:bg-slate-600 text-white rounded transition"
                        title="Test key against all known APIs"
                      >
                        {detectingKeyId === key.id ? 'Detecting...' : 'Detect'}
                      </button>
                      <button
                        onClick={() => deleteKey(key.id)}
                        className="px-3 py-1 text-sm bg-red-600/50 hover:bg-red-600 text-red-200 rounded transition"
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Supported Types Info */}
        <div className="mt-6 p-4 bg-slate-800/30 border border-slate-700/50 rounded-lg">
          <h3 className="text-sm font-semibold text-slate-300 mb-2">Supported Key Types for Testing</h3>
          <div className="flex flex-wrap gap-2">
            {supportedTypes.map(type => (
              <span key={type} className="px-2 py-1 text-xs bg-blue-900/30 text-blue-300 rounded">
                {type}
              </span>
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
