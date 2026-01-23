import re
import requests
from typing import Dict, List, Any, Optional
from datetime import datetime
import json

class TelegramTokenManager:
    """Manages Telegram bot tokens, validates them, and checks capabilities"""

    # Token format: bot_id:secret where bot_id is 8-12 digits, secret is 35+ alphanumeric with _ and -
    TOKEN_PATTERN = r'^\d{8,12}:[A-Za-z0-9_-]{35,}$'

    def __init__(self):
        self.base_url = "https://api.telegram.org/bot{token}/{method}"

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
                                'has_audio': 'audio' in msg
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

# Global instance
telegram_manager = TelegramTokenManager()
