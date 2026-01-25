import React, { useState, useEffect } from 'react';

const TelegramManager = () => {
  const [tokens, setTokens] = useState([]);
  const [newToken, setNewToken] = useState('');
  const [selectedTokenId, setSelectedTokenId] = useState('');
  const [messages, setMessages] = useState([]);
  const [loading, setLoading] = useState(false);
  const [fetchingAll, setFetchingAll] = useState(false);
  const [downloadingAll, setDownloadingAll] = useState(false);
  const [downloadingMedia, setDownloadingMedia] = useState({});
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  useEffect(() => {
    loadTokens();
  }, []);

  const loadTokens = async () => {
    try {
      const response = await fetch(`${window.location.protocol}//${window.location.hostname}/api/telegram/tokens`);
      const data = await response.json();
      setTokens(data.tokens || []);
    } catch (err) {
      setError('Failed to load tokens');
    }
  };

  const selectedToken = tokens.find(t => t.id === parseInt(selectedTokenId));

  const validateAndAddToken = async () => {
    if (!newToken.trim()) {
      setError('Please enter a token');
      return;
    }

    setLoading(true);
    setError('');
    setSuccess('');

    try {
      const response = await fetch(`${window.location.protocol}//${window.location.hostname}/api/telegram/validate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: newToken })
      });

      const data = await response.json();

      if (data.success) {
        setSuccess(`Token added: @${data.bot_info.username}`);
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
    if (!window.confirm('Delete this token and all its messages?')) return;

    try {
      await fetch(`${window.location.protocol}//${window.location.hostname}/api/telegram/tokens/${tokenId}`, {
        method: 'DELETE'
      });
      loadTokens();
      if (parseInt(selectedTokenId) === tokenId) {
        setSelectedTokenId('');
        setMessages([]);
      }
      setSuccess('Token deleted');
    } catch (err) {
      setError('Failed to delete token');
    }
  };

  const fetchMessages = async (tokenId) => {
    setLoading(true);
    setError('');
    try {
      const response = await fetch(`${window.location.protocol}//${window.location.hostname}/api/telegram/tokens/${tokenId}/fetch-messages`, {
        method: 'POST'
      });
      const data = await response.json();

      if (data.success) {
        setSuccess(`Fetched ${data.fetched} messages, saved ${data.saved} new`);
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

  const fetchAllTokenMessages = async () => {
    setFetchingAll(true);
    setError('');
    setSuccess('');

    let totalFetched = 0;
    let totalSaved = 0;
    let errors = [];

    for (const token of tokens) {
      try {
        const response = await fetch(`${window.location.protocol}//${window.location.hostname}/api/telegram/tokens/${token.id}/fetch-messages`, {
          method: 'POST'
        });
        const data = await response.json();

        if (data.success) {
          totalFetched += data.fetched || 0;
          totalSaved += data.saved || 0;
        } else {
          errors.push(`@${token.bot_username}: ${data.error}`);
        }
      } catch (err) {
        errors.push(`@${token.bot_username}: Network error`);
      }
    }

    setFetchingAll(false);

    if (errors.length > 0) {
      setError(`Some errors: ${errors.join(', ')}`);
    }
    setSuccess(`Fetched ${totalFetched} messages total, saved ${totalSaved} new across ${tokens.length} bots`);

    // Reload messages if a token is selected
    if (selectedTokenId) {
      loadMessages(parseInt(selectedTokenId));
    }
  };

  const loadMessages = async (tokenId) => {
    try {
      const response = await fetch(`${window.location.protocol}//${window.location.hostname}/api/telegram/messages?token_id=${tokenId}`);
      const data = await response.json();
      setMessages(data.messages || []);
    } catch (err) {
      setError('Failed to load messages');
    }
  };

  const downloadMedia = async (messageId) => {
    setDownloadingMedia(prev => ({ ...prev, [messageId]: true }));
    try {
      const response = await fetch(`${window.location.protocol}//${window.location.hostname}/api/telegram/messages/${messageId}/download-media`, {
        method: 'POST'
      });
      const data = await response.json();

      if (data.success) {
        // Update the message in state with the media_path
        setMessages(prev => prev.map(msg =>
          msg.id === messageId
            ? { ...msg, media_path: data.media_path, media_url: data.media_url }
            : msg
        ));
        setSuccess(`Downloaded: ${data.filename}`);
      } else {
        setError(data.error || 'Failed to download media');
      }
    } catch (err) {
      setError('Failed to download media');
    } finally {
      setDownloadingMedia(prev => ({ ...prev, [messageId]: false }));
    }
  };

  const downloadAllMedia = async () => {
    setDownloadingAll(true);
    setError('');
    try {
      const response = await fetch(`${window.location.protocol}//${window.location.hostname}/api/telegram/messages/download-all-media${selectedTokenId ? `?token_id=${selectedTokenId}` : ''}`, {
        method: 'POST'
      });
      const data = await response.json();

      if (data.success) {
        setSuccess(`Downloaded ${data.downloaded} files, skipped ${data.skipped} already downloaded, ${data.failed} failed`);
        // Reload messages to update media_path
        if (selectedTokenId) {
          loadMessages(parseInt(selectedTokenId));
        }
      } else {
        setError(data.error || 'Failed to download all media');
      }
    } catch (err) {
      setError('Failed to download all media');
    } finally {
      setDownloadingAll(false);
    }
  };

  const getMediaTypeIcon = (mediaInfo) => {
    if (!mediaInfo) return '📎';
    switch (mediaInfo.type) {
      case 'photo': return '🖼️';
      case 'video': return '🎬';
      case 'audio': return '🎵';
      case 'voice': return '🎤';
      case 'document': return '📄';
      case 'sticker': return '🎨';
      default: return '📎';
    }
  };

  const handleTokenSelect = (e) => {
    const tokenId = e.target.value;
    setSelectedTokenId(tokenId);
    if (tokenId) {
      loadMessages(parseInt(tokenId));
    } else {
      setMessages([]);
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900 p-6">
      <div className="max-w-7xl mx-auto">
        <div className="mb-6">
          <h1 className="text-3xl font-bold text-white mb-2">Telegram Token Manager</h1>
          <p className="text-slate-400">Manage and monitor Telegram bot tokens</p>
        </div>

        {error && (
          <div className="mb-4 p-4 bg-red-900/50 border border-red-500 rounded text-red-200">
            {error}
            <button onClick={() => setError('')} className="ml-2 text-red-300 hover:text-white">x</button>
          </div>
        )}

        {success && (
          <div className="mb-4 p-4 bg-green-900/50 border border-green-500 rounded text-green-200">
            {success}
            <button onClick={() => setSuccess('')} className="ml-2 text-green-300 hover:text-white">x</button>
          </div>
        )}

        {/* Add Token Section */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6 mb-6">
          <h2 className="text-xl font-semibold text-white mb-4">Add New Token</h2>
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

        {/* Token Selection Dropdown */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6 mb-6">
          <div className="flex flex-wrap items-center gap-4">
            <div className="flex-1 min-w-[300px]">
              <label className="block text-sm text-slate-400 mb-2">Select Bot Token</label>
              <select
                value={selectedTokenId}
                onChange={handleTokenSelect}
                className="w-full bg-slate-900/50 border border-slate-600 rounded px-4 py-3 text-white focus:outline-none focus:border-purple-500"
              >
                <option value="">-- Select a token --</option>
                {tokens.map((token) => (
                  <option key={token.id} value={token.id}>
                    @{token.bot_username || 'Unknown'} ({token.token_masked}) - {token.message_count || 0} msgs
                  </option>
                ))}
              </select>
            </div>

            <div className="flex gap-2 items-end">
              {selectedToken && (
                <>
                  <button
                    onClick={() => fetchMessages(selectedToken.id)}
                    disabled={loading}
                    className="px-4 py-3 bg-green-600 hover:bg-green-700 disabled:bg-slate-600 text-white rounded font-medium transition"
                  >
                    {loading ? 'Fetching...' : 'Fetch Messages'}
                  </button>
                  <button
                    onClick={() => deleteToken(selectedToken.id)}
                    className="px-4 py-3 bg-red-600 hover:bg-red-700 text-white rounded font-medium transition"
                  >
                    Delete
                  </button>
                </>
              )}
              <button
                onClick={fetchAllTokenMessages}
                disabled={fetchingAll || tokens.length === 0}
                className="px-4 py-3 bg-blue-600 hover:bg-blue-700 disabled:bg-slate-600 text-white rounded font-medium transition"
              >
                {fetchingAll ? 'Fetching All...' : `Fetch All (${tokens.length})`}
              </button>
            </div>
          </div>

          {/* Token Count Summary */}
          <div className="mt-4 text-sm text-slate-400">
            Total tokens: {tokens.length}
          </div>
        </div>

        {/* Token Details (if selected) */}
        {selectedToken && (
          <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6 mb-6">
            <h2 className="text-xl font-semibold text-white mb-4">
              Bot Details: @{selectedToken.bot_username}
            </h2>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              {/* Info */}
              <div>
                <h3 className="font-semibold text-white mb-3">Bot Information</h3>
                <div className="space-y-2 text-sm">
                  <div className="flex justify-between">
                    <span className="text-slate-400">Bot ID:</span>
                    <span className="text-white">{selectedToken.bot_id}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Name:</span>
                    <span className="text-white">{selectedToken.bot_name || 'N/A'}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Token:</span>
                    <span className="text-white font-mono text-xs">{selectedToken.token_masked}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Valid:</span>
                    <span className={selectedToken.is_valid ? 'text-green-400' : 'text-red-400'}>
                      {selectedToken.is_valid ? 'Yes' : 'No'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Capabilities */}
              {selectedToken.capabilities && (
                <div>
                  <h3 className="font-semibold text-white mb-3">Capabilities</h3>
                  <div className="grid grid-cols-2 gap-2 text-sm">
                    <div className={selectedToken.capabilities.can_read_messages ? 'text-green-300' : 'text-slate-500'}>
                      {selectedToken.capabilities.can_read_messages ? '[Y]' : '[N]'} Read Messages
                    </div>
                    <div className={selectedToken.capabilities.can_send_messages ? 'text-green-300' : 'text-slate-500'}>
                      {selectedToken.capabilities.can_send_messages ? '[Y]' : '[N]'} Send Messages
                    </div>
                    <div className={selectedToken.capabilities.can_get_updates ? 'text-green-300' : 'text-slate-500'}>
                      {selectedToken.capabilities.can_get_updates ? '[Y]' : '[N]'} Get Updates
                    </div>
                    <div className={selectedToken.capabilities.can_set_webhook ? 'text-green-300' : 'text-slate-500'}>
                      {selectedToken.capabilities.can_set_webhook ? '[Y]' : '[N]'} Set Webhook
                    </div>
                    <div className={selectedToken.capabilities.has_webhook ? 'text-blue-300' : 'text-slate-500'}>
                      {selectedToken.capabilities.has_webhook ? '[Y] Webhook Active' : '[N] No Webhook'}
                    </div>
                    <div className={selectedToken.capabilities.has_active_chats ? 'text-green-300' : 'text-slate-500'}>
                      {selectedToken.capabilities.has_active_chats ? '[Y]' : '[N]'} Active Chats ({selectedToken.capabilities.chat_count || 0})
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Webhook Info */}
            {selectedToken.capabilities && selectedToken.capabilities.has_webhook && (
              <div className="mt-4 p-4 bg-blue-900/30 border border-blue-500/50 rounded">
                <h3 className="font-semibold text-white mb-2">Webhook Active</h3>
                <div className="text-sm">
                  <div className="font-mono text-xs text-white bg-slate-900/50 p-2 rounded break-all">
                    {selectedToken.capabilities.webhook_url}
                  </div>
                  <p className="mt-2 text-xs text-slate-400">
                    Note: When a webhook is set, getUpdates won't return new messages.
                  </p>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Messages Section - At the bottom */}
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6">
          <div className="flex justify-between items-center mb-4">
            <h2 className="text-xl font-semibold text-white">
              Messages {selectedToken ? `from @${selectedToken.bot_username}` : ''} ({messages.length})
            </h2>
            {selectedToken && messages.some(m => m.has_media) && (
              <button
                onClick={downloadAllMedia}
                disabled={downloadingAll}
                className="px-4 py-2 bg-cyan-600 hover:bg-cyan-700 disabled:bg-slate-600 text-white rounded text-sm font-medium transition"
              >
                {downloadingAll ? 'Downloading...' : 'Download All Media'}
              </button>
            )}
          </div>

          {!selectedToken ? (
            <div className="text-center text-slate-400 py-12">
              <div className="text-4xl mb-4">^</div>
              <p>Select a token from the dropdown above to view messages</p>
            </div>
          ) : messages.length === 0 ? (
            <div className="text-center text-slate-400 py-12">
              <p>No messages yet. Click "Fetch Messages" to load.</p>
            </div>
          ) : (
            <div className="space-y-3 max-h-[600px] overflow-y-auto">
              {messages.map((msg) => {
                const mediaInfo = typeof msg.media_info === 'string' ? JSON.parse(msg.media_info) : msg.media_info;

                return (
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
                        {msg.chat_type}: {msg.chat_title}
                      </div>
                    )}

                    <div className="text-white whitespace-pre-wrap">
                      {msg.message_text || <span className="text-slate-500 italic">(no text)</span>}
                    </div>

                    {/* Media Section */}
                    {msg.has_media && (
                      <div className="mt-3 p-3 bg-slate-800/50 rounded border border-slate-600">
                        <div className="flex items-center gap-3">
                          <span className="text-2xl">{getMediaTypeIcon(mediaInfo)}</span>
                          <div className="flex-1">
                            <div className="text-sm text-blue-300">
                              {mediaInfo?.type || 'Media'} attachment
                              {mediaInfo?.file_name && (
                                <span className="text-slate-400 ml-2">({mediaInfo.file_name})</span>
                              )}
                            </div>
                            {mediaInfo?.file_size && (
                              <div className="text-xs text-slate-500">
                                Size: {(mediaInfo.file_size / 1024).toFixed(1)} KB
                              </div>
                            )}
                          </div>

                          {msg.media_path ? (
                            <a
                              href={`${window.location.protocol}//${window.location.hostname}${msg.media_path.replace(/.*\/media\//, '/media/')}`}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="px-3 py-1 bg-green-600 hover:bg-green-700 text-white rounded text-sm"
                            >
                              View
                            </a>
                          ) : mediaInfo?.file_id ? (
                            <button
                              onClick={() => downloadMedia(msg.id)}
                              disabled={downloadingMedia[msg.id]}
                              className="px-3 py-1 bg-blue-600 hover:bg-blue-700 disabled:bg-slate-600 text-white rounded text-sm"
                            >
                              {downloadingMedia[msg.id] ? 'Downloading...' : 'Download'}
                            </button>
                          ) : (
                            <span className="text-xs text-slate-500 italic">
                              Re-fetch to enable download
                            </span>
                          )}
                        </div>

                        {/* Preview for downloaded photos */}
                        {msg.media_path && mediaInfo?.type === 'photo' && (
                          <div className="mt-3">
                            <img
                              src={`${window.location.protocol}//${window.location.hostname}${msg.media_path.replace(/.*\/media\//, '/media/')}`}
                              alt="Downloaded media"
                              className="max-w-full max-h-64 rounded border border-slate-600"
                              onError={(e) => { e.target.style.display = 'none'; }}
                            />
                          </div>
                        )}

                        {/* Preview for downloaded videos */}
                        {msg.media_path && mediaInfo?.type === 'video' && (
                          <div className="mt-3">
                            <video
                              src={`${window.location.protocol}//${window.location.hostname}${msg.media_path.replace(/.*\/media\//, '/media/')}`}
                              controls
                              className="max-w-full max-h-64 rounded border border-slate-600"
                            />
                          </div>
                        )}

                        {/* Preview for downloaded audio */}
                        {msg.media_path && (mediaInfo?.type === 'audio' || mediaInfo?.type === 'voice') && (
                          <div className="mt-3">
                            <audio
                              src={`${window.location.protocol}//${window.location.hostname}${msg.media_path.replace(/.*\/media\//, '/media/')}`}
                              controls
                              className="w-full"
                            />
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default TelegramManager;
