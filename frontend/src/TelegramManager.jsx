import React, { useState, useEffect } from 'react';

const TelegramManager = () => {
  const [tokens, setTokens] = useState([]);
  const [newToken, setNewToken] = useState('');
  const [selectedToken, setSelectedToken] = useState(null);
  const [messages, setMessages] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  useEffect(() => {
    loadTokens();
  }, []);

  const loadTokens = async () => {
    try {
      const response = await fetch('http://localhost:8000/api/telegram/tokens');
      const data = await response.json();
      setTokens(data.tokens || []);
    } catch (err) {
      setError('Failed to load tokens');
    }
  };

  const validateAndAddToken = async () => {
    if (!newToken.trim()) {
      setError('Please enter a token');
      return;
    }

    setLoading(true);
    setError('');
    setSuccess('');

    try {
      const response = await fetch('http://localhost:8000/api/telegram/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: newToken })
      });

      const data = await response.json();

      if (data.success) {
        setSuccess(`✓ Token added: @${data.bot_info.username}`);
        setNewToken('');
        loadTokens();
      } else {
        setError(data.error || 'Invalid token');
      }
    } catch (err) {
      setError('Failed to validate token');
    } finally {
      setLoading(false);
    }
  };

  const deleteToken = async (tokenId) => {
    if (!confirm('Delete this token and all its messages?')) return;

    try {
      await fetch(`http://localhost:8000/api/telegram/tokens/${tokenId}`, {
        method: 'DELETE'
      });
      loadTokens();
      if (selectedToken?.id === tokenId) {
        setSelectedToken(null);
        setMessages([]);
      }
    } catch (err) {
      setError('Failed to delete token');
    }
  };

  const fetchMessages = async (tokenId) => {
    setLoading(true);
    try {
      const response = await fetch(`http://localhost:8000/api/telegram/tokens/${tokenId}/fetch-messages`, {
        method: 'POST'
      });
      const data = await response.json();

      if (data.success) {
        setSuccess(`✓ Fetched ${data.fetched} messages, saved ${data.saved} new`);
        loadMessages(tokenId);
      } else {
        setError(data.error || 'Failed to fetch messages');
      }
    } catch (err) {
      setError('Failed to fetch messages');
    } finally {
      setLoading(false);
    }
  };

  const loadMessages = async (tokenId) => {
    try {
      const response = await fetch(`http://localhost:8000/api/telegram/messages?token_id=${tokenId}`);
      const data = await response.json();
      setMessages(data.messages || []);
    } catch (err) {
      setError('Failed to load messages');
    }
  };

  const selectToken = (token) => {
    setSelectedToken(token);
    loadMessages(token.id);
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900 p-6">
      <div className="max-w-7xl mx-auto">
        <div className="mb-6">
          <h1 className="text-3xl font-bold text-white mb-2">📱 Telegram Token Manager</h1>
          <p className="text-slate-400">Manage and monitor Telegram bot tokens</p>
        </div>

        {error && (
          <div className="mb-4 p-4 bg-red-900/50 border border-red-500 rounded text-red-200">
            {error}
          </div>
        )}

        {success && (
          <div className="mb-4 p-4 bg-green-900/50 border border-green-500 rounded text-green-200">
            {success}
          </div>
        )}

        {/* Add Token Section */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6 mb-6">
          <h2 className="text-xl font-semibold text-white mb-4">➕ Add New Token</h2>
          <div className="flex gap-3">
            <input
              type="text"
              value={newToken}
              onChange={(e) => setNewToken(e.target.value)}
              placeholder="1234567890:ABCdefGhIJKlmNoPQRsTUVwxyZ"
              className="flex-1 bg-slate-900/50 border border-slate-600 rounded px-4 py-2 text-white focus:outline-none focus:border-purple-500"
              disabled={loading}
            />
            <button
              onClick={validateAndAddToken}
              disabled={loading}
              className="px-6 py-2 bg-purple-600 hover:bg-purple-700 disabled:bg-slate-600 text-white rounded font-medium transition"
            >
              {loading ? 'Validating...' : 'Add Token'}
            </button>
          </div>
          <p className="mt-2 text-xs text-slate-400">
            Format: bot_id:token_string (e.g., 123456789:ABCdefGhIJKlmNoPQRsTUVwxyZ)
          </p>
        </div>

        {/* Tokens List */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left Panel: Token List */}
          <div className="lg:col-span-1">
            <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6">
              <h2 className="text-xl font-semibold text-white mb-4">
                🔑 Stored Tokens ({tokens.length})
              </h2>
              <div className="space-y-3">
                {tokens.map((token) => (
                  <div
                    key={token.id}
                    className={`p-4 rounded border cursor-pointer transition ${
                      selectedToken?.id === token.id
                        ? 'bg-purple-900/30 border-purple-500'
                        : 'bg-slate-900/50 border-slate-600 hover:border-purple-500'
                    }`}
                    onClick={() => selectToken(token)}
                  >
                    <div className="flex justify-between items-start mb-2">
                      <div className="flex-1">
                        <div className="font-semibold text-white">
                          @{token.bot_username || 'Unknown'}
                        </div>
                        <div className="text-xs text-slate-400 mt-1">
                          {token.bot_name}
                        </div>
                      </div>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          deleteToken(token.id);
                        }}
                        className="text-red-400 hover:text-red-300 text-sm"
                      >
                        ✕
                      </button>
                    </div>
                    <div className="text-xs text-slate-500 font-mono">
                      {token.token_masked}
                    </div>

                    {/* Capabilities */}
                    {token.capabilities && (
                      <div className="mt-3 flex flex-wrap gap-1">
                        {token.capabilities.can_read_messages && (
                          <span className="text-xs px-2 py-1 bg-green-900/30 text-green-300 rounded">
                            📨 Read
                          </span>
                        )}
                        {token.capabilities.can_send_messages && (
                          <span className="text-xs px-2 py-1 bg-blue-900/30 text-blue-300 rounded">
                            ✉️ Send
                          </span>
                        )}
                        {token.capabilities.has_active_chats && (
                          <span className="text-xs px-2 py-1 bg-purple-900/30 text-purple-300 rounded">
                            💬 {token.capabilities.chat_count} chats
                          </span>
                        )}
                        {token.capabilities.has_webhook && (
                          <span className="text-xs px-2 py-1 bg-blue-900/30 text-blue-300 rounded">
                            🔗 Webhook
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                ))}

                {tokens.length === 0 && (
                  <div className="text-center text-slate-400 py-8">
                    No tokens added yet
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Right Panel: Token Details & Messages */}
          <div className="lg:col-span-2">
            {selectedToken ? (
              <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6">
                <div className="flex justify-between items-center mb-6">
                  <div>
                    <h2 className="text-2xl font-semibold text-white">
                      @{selectedToken.bot_username}
                    </h2>
                    <p className="text-slate-400">Bot ID: {selectedToken.bot_id}</p>
                  </div>
                  <button
                    onClick={() => fetchMessages(selectedToken.id)}
                    disabled={loading}
                    className="px-4 py-2 bg-green-600 hover:bg-green-700 disabled:bg-slate-600 text-white rounded font-medium transition"
                  >
                    {loading ? 'Fetching...' : '🔄 Fetch New Messages'}
                  </button>
                </div>

                {/* Webhook Info */}
                {selectedToken.capabilities && selectedToken.capabilities.has_webhook && (
                  <div className="mb-6 p-4 bg-blue-900/30 border border-blue-500/50 rounded">
                    <h3 className="font-semibold text-white mb-3">🔗 Webhook Active</h3>
                    <div className="text-sm">
                      <div className="text-blue-300 mb-1">Webhook URL:</div>
                      <div className="font-mono text-xs text-white bg-slate-900/50 p-2 rounded break-all">
                        {selectedToken.capabilities.webhook_url}
                      </div>
                      <p className="mt-2 text-xs text-slate-400">
                        Note: When a webhook is set, getUpdates won't return new messages. Messages are sent directly to the webhook URL.
                      </p>
                    </div>
                  </div>
                )}

                {/* Capabilities Details */}
                {selectedToken.capabilities && (
                  <div className="mb-6 p-4 bg-slate-900/50 rounded">
                    <h3 className="font-semibold text-white mb-3">🔐 Capabilities</h3>
                    <div className="grid grid-cols-2 gap-2 text-sm">
                      <div className={selectedToken.capabilities.can_read_messages ? 'text-green-300' : 'text-slate-500'}>
                        {selectedToken.capabilities.can_read_messages ? '✓' : '✗'} Read Messages
                      </div>
                      <div className={selectedToken.capabilities.can_send_messages ? 'text-green-300' : 'text-slate-500'}>
                        {selectedToken.capabilities.can_send_messages ? '✓' : '✗'} Send Messages
                      </div>
                      <div className={selectedToken.capabilities.can_get_updates ? 'text-green-300' : 'text-slate-500'}>
                        {selectedToken.capabilities.can_get_updates ? '✓' : '✗'} Get Updates
                      </div>
                      <div className={selectedToken.capabilities.can_set_webhook ? 'text-green-300' : 'text-slate-500'}>
                        {selectedToken.capabilities.can_set_webhook ? '✓' : '✗'} Set Webhook
                      </div>
                      <div className={selectedToken.capabilities.has_webhook ? 'text-blue-300' : 'text-slate-500'}>
                        {selectedToken.capabilities.has_webhook ? '✓ Webhook Active' : '✗ No Webhook'}
                      </div>
                      <div className={selectedToken.capabilities.has_active_chats ? 'text-green-300' : 'text-slate-500'}>
                        {selectedToken.capabilities.has_active_chats ? '✓' : '✗'} Active Chats ({selectedToken.capabilities.chat_count || 0})
                      </div>
                    </div>
                  </div>
                )}

                {/* Messages */}
                <div>
                  <h3 className="font-semibold text-white mb-3">
                    💬 Messages ({messages.length})
                  </h3>
                  <div className="space-y-3 max-h-96 overflow-y-auto">
                    {messages.map((msg) => (
                      <div
                        key={msg.id}
                        className="p-4 bg-slate-900/50 rounded border border-slate-700"
                      >
                        <div className="flex justify-between items-start mb-2">
                          <div>
                            <span className="font-semibold text-purple-300">
                              {msg.from_first_name || msg.from_username || `User ${msg.from_user_id}`}
                            </span>
                            {msg.from_username && (
                              <span className="text-xs text-slate-400 ml-2">
                                @{msg.from_username}
                              </span>
                            )}
                          </div>
                          <span className="text-xs text-slate-500">
                            {new Date(msg.message_date * 1000).toLocaleString()}
                          </span>
                        </div>

                        {msg.chat_title && (
                          <div className="text-xs text-slate-400 mb-2">
                            📱 {msg.chat_type}: {msg.chat_title}
                          </div>
                        )}

                        <div className="text-white whitespace-pre-wrap">
                          {msg.message_text || <span className="text-slate-500 italic">(no text)</span>}
                        </div>

                        {msg.has_media && (
                          <div className="mt-2 text-xs text-blue-300">
                            📎 Contains media
                          </div>
                        )}
                      </div>
                    ))}

                    {messages.length === 0 && (
                      <div className="text-center text-slate-400 py-8">
                        No messages yet. Click "Fetch New Messages" to load.
                      </div>
                    )}
                  </div>
                </div>
              </div>
            ) : (
              <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-12 text-center">
                <div className="text-6xl mb-4">📱</div>
                <p className="text-slate-400">
                  Select a token from the list to view details and messages
                </p>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export default TelegramManager;
