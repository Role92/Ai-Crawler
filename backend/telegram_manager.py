import re
import requests
import os
from typing import Dict, List, Any, Optional
from datetime import datetime
import json

class TelegramTokenManager:
    """Manages Telegram bot tokens, validates them, and checks capabilities"""

    # Token format: bot_id:secret where bot_id is 8-12 digits, secret is 35+ alphanumeric with _ and -
    TOKEN_PATTERN = r'^\d{8,12}:[A-Za-z0-9_-]{35,}$'

    def __init__(self):
        self.base_url = "https://api.telegram.org/bot{token}/{method}"
        self.file_url = "https://api.telegram.org/file/bot{token}/{file_path}"
        self.media_dir = os.path.join(os.path.dirname(__file__), 'media', 'telegram')
        os.makedirs(self.media_dir, exist_ok=True)

    def validate_token_format(self, token: str) -> bool:
        """Validate token has correct format"""
        return bool(re.match(self.TOKEN_PATTERN, token))

    def test_token(self, token: str) -> Dict[str, Any]:
        """Test if token is valid and get bot info"""
        try:
            url = self.base_url.format(token=token, method='getMe')
            response = requests.get(url, timeout=10)

            if response.status_code == 200:
                data = response.json()
                if data.get('ok'):
                    bot_info = data.get('result', {})
                    return {
                        'valid': True,
                        'bot_info': {
                            'id': bot_info.get('id'),
                            'username': bot_info.get('username'),
                            'first_name': bot_info.get('first_name'),
                            'can_join_groups': bot_info.get('can_join_groups', False),
                            'can_read_all_group_messages': bot_info.get('can_read_all_group_messages', False),
                            'supports_inline_queries': bot_info.get('supports_inline_queries', False)
                        }
                    }

            return {'valid': False, 'error': 'Invalid token or API error'}
        except Exception as e:
            return {'valid': False, 'error': str(e)}

    def check_capabilities(self, token: str) -> Dict[str, Any]:
        """Check all capabilities of the bot token"""
        capabilities = {
            'can_send_messages': False,
            'can_read_messages': False,
            'can_get_updates': False,
            'can_set_webhook': False,
            'can_get_chat_info': False,
            'can_get_file': False,
            'has_active_chats': False,
            'chat_count': 0
        }

        try:
            # Test getMe - basic validity
            me_url = self.base_url.format(token=token, method='getMe')
            me_response = requests.get(me_url, timeout=10)

            if me_response.status_code != 200 or not me_response.json().get('ok'):
                return {'error': 'Invalid token'}

            bot_info = me_response.json().get('result', {})
            capabilities['bot_username'] = bot_info.get('username')
            capabilities['bot_id'] = bot_info.get('id')

            # Test getUpdates - can read messages
            updates_url = self.base_url.format(token=token, method='getUpdates')
            updates_response = requests.get(updates_url, params={'limit': 1}, timeout=10)

            if updates_response.status_code == 200 and updates_response.json().get('ok'):
                capabilities['can_get_updates'] = True
                capabilities['can_read_messages'] = True

                updates = updates_response.json().get('result', [])
                if updates:
                    capabilities['has_active_chats'] = True

                    # Count unique chats
                    chat_ids = set()
                    for update in updates:
                        if 'message' in update:
                            chat_ids.add(update['message']['chat']['id'])
                    capabilities['chat_count'] = len(chat_ids)

            # Test getWebhookInfo
            webhook_url = self.base_url.format(token=token, method='getWebhookInfo')
            webhook_response = requests.get(webhook_url, timeout=10)

            if webhook_response.status_code == 200 and webhook_response.json().get('ok'):
                capabilities['can_set_webhook'] = True
                webhook_info = webhook_response.json().get('result', {})
                capabilities['webhook_url'] = webhook_info.get('url', '')
                capabilities['has_webhook'] = bool(webhook_info.get('url'))

            # Check if bot can send messages (we won't actually send, just check API availability)
            capabilities['can_send_messages'] = True  # If getMe works, sendMessage endpoint exists
            capabilities['can_get_chat_info'] = True
            capabilities['can_get_file'] = True

            return capabilities

        except Exception as e:
            return {'error': str(e)}

    def get_messages(self, token: str, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        """Get messages/updates from the bot"""
        try:
            url = self.base_url.format(token=token, method='getUpdates')
            params = {
                'limit': min(limit, 100),  # Telegram max is 100
                'offset': offset,
                'timeout': 10
            }

            response = requests.get(url, params=params, timeout=15)

            if response.status_code == 200:
                data = response.json()
                if data.get('ok'):
                    updates = data.get('result', [])

                    # Parse updates into readable format
                    messages = []
                    for update in updates:
                        if 'message' in update:
                            msg = update['message']

                            # Extract media info
                            media_info = self._extract_media_info(msg)

                            messages.append({
                                'update_id': update['update_id'],
                                'message_id': msg.get('message_id'),
                                'from': {
                                    'id': msg.get('from', {}).get('id'),
                                    'username': msg.get('from', {}).get('username'),
                                    'first_name': msg.get('from', {}).get('first_name'),
                                    'last_name': msg.get('from', {}).get('last_name')
                                },
                                'chat': {
                                    'id': msg.get('chat', {}).get('id'),
                                    'type': msg.get('chat', {}).get('type'),
                                    'title': msg.get('chat', {}).get('title'),
                                    'username': msg.get('chat', {}).get('username')
                                },
                                'date': msg.get('date'),
                                'text': msg.get('text', ''),
                                'has_photo': 'photo' in msg,
                                'has_document': 'document' in msg,
                                'has_video': 'video' in msg,
                                'has_audio': 'audio' in msg,
                                'media_info': media_info
                            })

                    return {
                        'success': True,
                        'messages': messages,
                        'count': len(messages)
                    }

            return {'success': False, 'error': 'Failed to fetch messages'}

        except Exception as e:
            return {'success': False, 'error': str(e)}

    def get_chat_info(self, token: str, chat_id: int) -> Dict[str, Any]:
        """Get information about a specific chat"""
        try:
            url = self.base_url.format(token=token, method='getChat')
            response = requests.get(url, params={'chat_id': chat_id}, timeout=10)

            if response.status_code == 200:
                data = response.json()
                if data.get('ok'):
                    return {'success': True, 'chat': data.get('result', {})}

            return {'success': False, 'error': 'Failed to get chat info'}

        except Exception as e:
            return {'success': False, 'error': str(e)}

    def _extract_media_info(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Extract media file info from a message"""
        media_info = None

        if 'photo' in msg:
            # Photos come as array of sizes, get the largest
            photos = msg['photo']
            largest = max(photos, key=lambda p: p.get('file_size', 0))
            media_info = {
                'type': 'photo',
                'file_id': largest.get('file_id'),
                'file_unique_id': largest.get('file_unique_id'),
                'file_size': largest.get('file_size'),
                'width': largest.get('width'),
                'height': largest.get('height')
            }
        elif 'document' in msg:
            doc = msg['document']
            media_info = {
                'type': 'document',
                'file_id': doc.get('file_id'),
                'file_unique_id': doc.get('file_unique_id'),
                'file_name': doc.get('file_name', 'unknown'),
                'mime_type': doc.get('mime_type', 'application/octet-stream'),
                'file_size': doc.get('file_size')
            }
        elif 'video' in msg:
            vid = msg['video']
            media_info = {
                'type': 'video',
                'file_id': vid.get('file_id'),
                'file_unique_id': vid.get('file_unique_id'),
                'file_name': vid.get('file_name', 'video.mp4'),
                'mime_type': vid.get('mime_type', 'video/mp4'),
                'file_size': vid.get('file_size'),
                'width': vid.get('width'),
                'height': vid.get('height'),
                'duration': vid.get('duration')
            }
        elif 'audio' in msg:
            audio = msg['audio']
            media_info = {
                'type': 'audio',
                'file_id': audio.get('file_id'),
                'file_unique_id': audio.get('file_unique_id'),
                'file_name': audio.get('file_name', 'audio.mp3'),
                'mime_type': audio.get('mime_type', 'audio/mpeg'),
                'file_size': audio.get('file_size'),
                'duration': audio.get('duration'),
                'performer': audio.get('performer'),
                'title': audio.get('title')
            }
        elif 'voice' in msg:
            voice = msg['voice']
            media_info = {
                'type': 'voice',
                'file_id': voice.get('file_id'),
                'file_unique_id': voice.get('file_unique_id'),
                'mime_type': voice.get('mime_type', 'audio/ogg'),
                'file_size': voice.get('file_size'),
                'duration': voice.get('duration')
            }
        elif 'video_note' in msg:
            vn = msg['video_note']
            media_info = {
                'type': 'video_note',
                'file_id': vn.get('file_id'),
                'file_unique_id': vn.get('file_unique_id'),
                'file_size': vn.get('file_size'),
                'duration': vn.get('duration')
            }
        elif 'sticker' in msg:
            sticker = msg['sticker']
            media_info = {
                'type': 'sticker',
                'file_id': sticker.get('file_id'),
                'file_unique_id': sticker.get('file_unique_id'),
                'file_size': sticker.get('file_size'),
                'emoji': sticker.get('emoji'),
                'set_name': sticker.get('set_name')
            }

        return media_info

    def get_file_info(self, token: str, file_id: str) -> Dict[str, Any]:
        """Get file info from Telegram (needed to get file_path for download)"""
        try:
            url = self.base_url.format(token=token, method='getFile')
            response = requests.get(url, params={'file_id': file_id}, timeout=10)

            if response.status_code == 200:
                data = response.json()
                if data.get('ok'):
                    return {'success': True, 'file': data.get('result', {})}

            return {'success': False, 'error': 'Failed to get file info'}
        except Exception as e:
            return {'success': False, 'error': str(e)}

    def download_media(self, token: str, file_id: str, message_id: int, media_type: str = 'file') -> Dict[str, Any]:
        """Download media file from Telegram"""
        try:
            # First get file info to get file_path
            file_info = self.get_file_info(token, file_id)
            if not file_info.get('success'):
                return file_info

            file_data = file_info.get('file', {})
            file_path = file_data.get('file_path')
            file_size = file_data.get('file_size', 0)

            if not file_path:
                return {'success': False, 'error': 'No file_path returned'}

            # Check file size (Telegram limit is 20MB for bots)
            if file_size > 20 * 1024 * 1024:
                return {'success': False, 'error': 'File too large (>20MB)'}

            # Download the file
            download_url = self.file_url.format(token=token, file_path=file_path)
            response = requests.get(download_url, timeout=60, stream=True)

            if response.status_code != 200:
                return {'success': False, 'error': f'Download failed with status {response.status_code}'}

            # Determine file extension from file_path
            ext = os.path.splitext(file_path)[1] or self._get_extension_for_type(media_type)

            # Create subdirectory for this media type
            type_dir = os.path.join(self.media_dir, media_type)
            os.makedirs(type_dir, exist_ok=True)

            # Save file with message_id in name
            local_filename = f"msg_{message_id}_{file_data.get('file_unique_id', 'unknown')}{ext}"
            local_path = os.path.join(type_dir, local_filename)

            with open(local_path, 'wb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    f.write(chunk)

            return {
                'success': True,
                'local_path': local_path,
                'file_size': file_size,
                'original_path': file_path,
                'filename': local_filename
            }

        except Exception as e:
            return {'success': False, 'error': str(e)}

    def _get_extension_for_type(self, media_type: str) -> str:
        """Get default file extension for media type"""
        extensions = {
            'photo': '.jpg',
            'video': '.mp4',
            'audio': '.mp3',
            'voice': '.ogg',
            'video_note': '.mp4',
            'sticker': '.webp',
            'document': ''
        }
        return extensions.get(media_type, '')

# Global instance
telegram_manager = TelegramTokenManager()
