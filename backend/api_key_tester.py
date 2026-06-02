import requests
from typing import Dict, Any, Optional


class APIKeyTester:
    """Test various API keys for validity"""

    @staticmethod
    def test_openai_key(api_key: str) -> Dict[str, Any]:
        """Test OpenAI API key validity"""
        try:
            headers = {
                'Authorization': f'Bearer {api_key}',
                'Content-Type': 'application/json'
            }

            # Use the models endpoint which is lightweight
            response = requests.get(
                'https://api.openai.com/v1/models',
                headers=headers,
                timeout=10
            )

            if response.status_code == 200:
                data = response.json()
                models = data.get('data', [])
                model_names = [m.get('id') for m in models[:10]]

                return {
                    'valid': True,
                    'info': {
                        'models_available': len(models),
                        'sample_models': model_names,
                        'organization': response.headers.get('openai-organization', 'Unknown')
                    },
                    'error': None
                }
            elif response.status_code == 401:
                return {
                    'valid': False,
                    'info': None,
                    'error': 'Invalid API key'
                }
            elif response.status_code == 429:
                return {
                    'valid': True,  # Key is valid but rate limited
                    'info': {'rate_limited': True},
                    'error': 'Rate limited - key appears valid'
                }
            else:
                return {
                    'valid': False,
                    'info': None,
                    'error': f'HTTP {response.status_code}: {response.text[:200]}'
                }

        except requests.exceptions.Timeout:
            return {
                'valid': None,
                'info': None,
                'error': 'Request timed out'
            }
        except Exception as e:
            return {
                'valid': None,
                'info': None,
                'error': str(e)
            }

    @staticmethod
    def test_anthropic_key(api_key: str) -> Dict[str, Any]:
        """Test Anthropic API key validity"""
        try:
            headers = {
                'x-api-key': api_key,
                'Content-Type': 'application/json',
                'anthropic-version': '2023-06-01'
            }

            # Try a minimal message request
            response = requests.post(
                'https://api.anthropic.com/v1/messages',
                headers=headers,
                json={
                    'model': 'claude-3-haiku-20240307',
                    'max_tokens': 1,
                    'messages': [{'role': 'user', 'content': 'hi'}]
                },
                timeout=15
            )

            if response.status_code == 200:
                return {
                    'valid': True,
                    'info': {
                        'status': 'API key is valid',
                        'model_tested': 'claude-3-haiku-20240307'
                    },
                    'error': None
                }
            elif response.status_code == 401:
                return {
                    'valid': False,
                    'info': None,
                    'error': 'Invalid API key'
                }
            elif response.status_code == 429:
                return {
                    'valid': True,
                    'info': {'rate_limited': True},
                    'error': 'Rate limited - key appears valid'
                }
            else:
                error_msg = response.json().get('error', {}).get('message', response.text[:200])
                return {
                    'valid': False,
                    'info': None,
                    'error': f'HTTP {response.status_code}: {error_msg}'
                }

        except requests.exceptions.Timeout:
            return {
                'valid': None,
                'info': None,
                'error': 'Request timed out'
            }
        except Exception as e:
            return {
                'valid': None,
                'info': None,
                'error': str(e)
            }

    @staticmethod
    def test_stripe_key(api_key: str) -> Dict[str, Any]:
        """Test Stripe API key validity"""
        try:
            # Determine key type
            is_live = api_key.startswith('sk_live_') or api_key.startswith('rk_live_')
            is_test = api_key.startswith('sk_test_') or api_key.startswith('rk_test_')
            is_publishable = api_key.startswith('pk_')

            if is_publishable:
                return {
                    'valid': None,
                    'info': {'key_type': 'publishable'},
                    'error': 'Publishable keys cannot be validated server-side'
                }

            # Use the balance endpoint to validate
            response = requests.get(
                'https://api.stripe.com/v1/balance',
                auth=(api_key, ''),
                timeout=10
            )

            if response.status_code == 200:
                data = response.json()
                available = data.get('available', [])
                pending = data.get('pending', [])

                return {
                    'valid': True,
                    'info': {
                        'key_type': 'live' if is_live else 'test',
                        'livemode': data.get('livemode', False),
                        'available_balance': available,
                        'pending_balance': pending
                    },
                    'error': None
                }
            elif response.status_code == 401:
                return {
                    'valid': False,
                    'info': None,
                    'error': 'Invalid API key'
                }
            else:
                error = response.json().get('error', {})
                return {
                    'valid': False,
                    'info': None,
                    'error': f"{error.get('type', 'Unknown')}: {error.get('message', response.text[:200])}"
                }

        except requests.exceptions.Timeout:
            return {
                'valid': None,
                'info': None,
                'error': 'Request timed out'
            }
        except Exception as e:
            return {
                'valid': None,
                'info': None,
                'error': str(e)
            }

    @staticmethod
    def test_github_token(token: str) -> Dict[str, Any]:
        """Test GitHub token validity"""
        try:
            headers = {
                'Authorization': f'Bearer {token}',
                'Accept': 'application/vnd.github.v3+json'
            }

            response = requests.get(
                'https://api.github.com/user',
                headers=headers,
                timeout=10
            )

            if response.status_code == 200:
                data = response.json()
                return {
                    'valid': True,
                    'info': {
                        'username': data.get('login'),
                        'name': data.get('name'),
                        'email': data.get('email'),
                        'public_repos': data.get('public_repos'),
                        'scopes': response.headers.get('x-oauth-scopes', '').split(', ')
                    },
                    'error': None
                }
            elif response.status_code == 401:
                return {
                    'valid': False,
                    'info': None,
                    'error': 'Invalid token'
                }
            else:
                return {
                    'valid': False,
                    'info': None,
                    'error': f'HTTP {response.status_code}'
                }

        except Exception as e:
            return {
                'valid': None,
                'info': None,
                'error': str(e)
            }

    @staticmethod
    def test_huggingface_token(token: str) -> Dict[str, Any]:
        """Test HuggingFace token validity"""
        try:
            headers = {
                'Authorization': f'Bearer {token}'
            }

            response = requests.get(
                'https://huggingface.co/api/whoami-v2',
                headers=headers,
                timeout=10
            )

            if response.status_code == 200:
                data = response.json()
                return {
                    'valid': True,
                    'info': {
                        'username': data.get('name'),
                        'email': data.get('email'),
                        'type': data.get('type'),
                        'organizations': [org.get('name') for org in data.get('orgs', [])]
                    },
                    'error': None
                }
            elif response.status_code == 401:
                return {
                    'valid': False,
                    'info': None,
                    'error': 'Invalid token'
                }
            else:
                return {
                    'valid': False,
                    'info': None,
                    'error': f'HTTP {response.status_code}'
                }

        except Exception as e:
            return {
                'valid': None,
                'info': None,
                'error': str(e)
            }

    @staticmethod
    def test_sendgrid_key(api_key: str) -> Dict[str, Any]:
        """Test SendGrid API key validity"""
        try:
            headers = {
                'Authorization': f'Bearer {api_key}'
            }

            response = requests.get(
                'https://api.sendgrid.com/v3/user/profile',
                headers=headers,
                timeout=10
            )

            if response.status_code == 200:
                data = response.json()
                return {
                    'valid': True,
                    'info': {
                        'email': data.get('email'),
                        'username': data.get('username'),
                        'first_name': data.get('first_name'),
                        'last_name': data.get('last_name')
                    },
                    'error': None
                }
            elif response.status_code == 401:
                return {
                    'valid': False,
                    'info': None,
                    'error': 'Invalid API key'
                }
            else:
                return {
                    'valid': False,
                    'info': None,
                    'error': f'HTTP {response.status_code}'
                }

        except Exception as e:
            return {
                'valid': None,
                'info': None,
                'error': str(e)
            }

    @staticmethod
    def test_gitlab_token(token: str) -> Dict[str, Any]:
        """Test GitLab Personal Access Token validity"""
        try:
            headers = {'PRIVATE-TOKEN': token}
            response = requests.get(
                'https://gitlab.com/api/v4/user',
                headers=headers,
                timeout=10
            )
            if response.status_code == 200:
                data = response.json()
                return {
                    'valid': True,
                    'info': {
                        'username': data.get('username'),
                        'name': data.get('name'),
                        'email': data.get('email'),
                        'is_admin': data.get('is_admin', False),
                        'scopes': response.headers.get('x-oauth-scopes', 'unknown'),
                    },
                    'error': None
                }
            elif response.status_code == 401:
                return {'valid': False, 'info': None, 'error': 'Invalid token'}
            else:
                return {'valid': False, 'info': None, 'error': f'HTTP {response.status_code}'}
        except requests.exceptions.Timeout:
            return {'valid': None, 'info': None, 'error': 'Request timed out'}
        except Exception as e:
            return {'valid': None, 'info': None, 'error': str(e)}

    @staticmethod
    def test_groq_key(api_key: str) -> Dict[str, Any]:
        """Test Groq API key validity"""
        try:
            headers = {'Authorization': f'Bearer {api_key}'}
            response = requests.get(
                'https://api.groq.com/openai/v1/models',
                headers=headers,
                timeout=10
            )
            if response.status_code == 200:
                data = response.json()
                models = data.get('data', [])
                return {
                    'valid': True,
                    'info': {
                        'models_available': len(models),
                        'sample_models': [m.get('id') for m in models[:5]],
                    },
                    'error': None
                }
            elif response.status_code == 401:
                return {'valid': False, 'info': None, 'error': 'Invalid API key'}
            elif response.status_code == 429:
                return {'valid': True, 'info': {'rate_limited': True}, 'error': 'Rate limited - key appears valid'}
            else:
                return {'valid': False, 'info': None, 'error': f'HTTP {response.status_code}'}
        except requests.exceptions.Timeout:
            return {'valid': None, 'info': None, 'error': 'Request timed out'}
        except Exception as e:
            return {'valid': None, 'info': None, 'error': str(e)}

    @staticmethod
    def test_cloudflare_token(token: str) -> Dict[str, Any]:
        """Test Cloudflare API Token validity"""
        try:
            headers = {'Authorization': f'Bearer {token}'}
            response = requests.get(
                'https://api.cloudflare.com/client/v4/user/tokens/verify',
                headers=headers,
                timeout=10
            )
            if response.status_code == 200:
                data = response.json()
                if data.get('success'):
                    result_data = data.get('result', {})
                    return {
                        'valid': True,
                        'info': {
                            'token_id': result_data.get('id'),
                            'status': result_data.get('status'),
                        },
                        'error': None
                    }
            elif response.status_code == 401:
                return {'valid': False, 'info': None, 'error': 'Invalid token'}
            return {'valid': False, 'info': None, 'error': f'HTTP {response.status_code}'}
        except requests.exceptions.Timeout:
            return {'valid': None, 'info': None, 'error': 'Request timed out'}
        except Exception as e:
            return {'valid': None, 'info': None, 'error': str(e)}

    @staticmethod
    def test_twilio_credentials(account_sid: str, auth_token: str) -> Dict[str, Any]:
        """Test Twilio Account SID + Auth Token pair"""
        try:
            response = requests.get(
                'https://api.twilio.com/2010-04-01/Accounts.json',
                auth=(account_sid, auth_token),
                timeout=10
            )
            if response.status_code == 200:
                data = response.json()
                accounts = data.get('accounts', [])
                account = accounts[0] if accounts else {}
                return {
                    'valid': True,
                    'info': {
                        'friendly_name': account.get('friendly_name'),
                        'status': account.get('status'),
                        'type': account.get('type'),
                    },
                    'error': None
                }
            elif response.status_code == 401:
                return {'valid': False, 'info': None, 'error': 'Invalid credentials'}
            else:
                return {'valid': False, 'info': None, 'error': f'HTTP {response.status_code}'}
        except requests.exceptions.Timeout:
            return {'valid': None, 'info': None, 'error': 'Request timed out'}
        except Exception as e:
            return {'valid': None, 'info': None, 'error': str(e)}

    @staticmethod
    def test_ngrok_key(api_key: str) -> Dict[str, Any]:
        """Test ngrok API key validity"""
        try:
            headers = {
                'Authorization': f'Bearer {api_key}',
                'Ngrok-Version': '2'
            }

            response = requests.get(
                'https://api.ngrok.com/endpoints',
                headers=headers,
                timeout=10
            )

            if response.status_code == 200:
                data = response.json()
                endpoints = data.get('endpoints', [])
                return {
                    'valid': True,
                    'info': {
                        'endpoints': len(endpoints),
                        'status': 'API key is valid'
                    },
                    'error': None
                }
            elif response.status_code == 401:
                return {
                    'valid': False,
                    'info': None,
                    'error': 'Invalid API key'
                }
            elif response.status_code == 429:
                return {
                    'valid': True,
                    'info': {'rate_limited': True},
                    'error': 'Rate limited - key appears valid'
                }
            else:
                return {
                    'valid': False,
                    'info': None,
                    'error': f'HTTP {response.status_code}: {response.text[:200]}'
                }

        except requests.exceptions.Timeout:
            return {
                'valid': None,
                'info': None,
                'error': 'Request timed out'
            }
        except Exception as e:
            return {
                'valid': None,
                'info': None,
                'error': str(e)
            }

    @staticmethod
    def test_slack_token(token: str) -> Dict[str, Any]:
        """Test Slack token via auth.test (works for bot/user/app tokens)"""
        try:
            response = requests.post(
                'https://slack.com/api/auth.test',
                headers={'Authorization': f'Bearer {token}'},
                timeout=10
            )
            data = response.json()
            if data.get('ok'):
                return {
                    'valid': True,
                    'info': {
                        'team': data.get('team'),
                        'user': data.get('user'),
                        'team_id': data.get('team_id'),
                    },
                    'error': None
                }
            return {'valid': False, 'info': None, 'error': data.get('error', 'invalid_auth')}
        except requests.exceptions.Timeout:
            return {'valid': None, 'info': None, 'error': 'Request timed out'}
        except Exception as e:
            return {'valid': None, 'info': None, 'error': str(e)}

    @staticmethod
    def test_digitalocean_token(token: str) -> Dict[str, Any]:
        """Test DigitalOcean personal access token via /v2/account"""
        try:
            response = requests.get(
                'https://api.digitalocean.com/v2/account',
                headers={'Authorization': f'Bearer {token}'},
                timeout=10
            )
            if response.status_code == 200:
                account = response.json().get('account', {})
                return {
                    'valid': True,
                    'info': {
                        'email': account.get('email'),
                        'status': account.get('status'),
                        'droplet_limit': account.get('droplet_limit'),
                    },
                    'error': None
                }
            elif response.status_code == 401:
                return {'valid': False, 'info': None, 'error': 'Invalid token'}
            return {'valid': False, 'info': None, 'error': f'HTTP {response.status_code}'}
        except requests.exceptions.Timeout:
            return {'valid': None, 'info': None, 'error': 'Request timed out'}
        except Exception as e:
            return {'valid': None, 'info': None, 'error': str(e)}

    @staticmethod
    def test_npm_token(token: str) -> Dict[str, Any]:
        """Test npm access token via registry whoami"""
        try:
            response = requests.get(
                'https://registry.npmjs.org/-/whoami',
                headers={'Authorization': f'Bearer {token}'},
                timeout=10
            )
            if response.status_code == 200:
                return {
                    'valid': True,
                    'info': {'username': response.json().get('username')},
                    'error': None
                }
            elif response.status_code in (401, 403):
                return {'valid': False, 'info': None, 'error': 'Invalid token'}
            return {'valid': False, 'info': None, 'error': f'HTTP {response.status_code}'}
        except requests.exceptions.Timeout:
            return {'valid': None, 'info': None, 'error': 'Request timed out'}
        except Exception as e:
            return {'valid': None, 'info': None, 'error': str(e)}

    @staticmethod
    def test_google_api_key(api_key: str) -> Dict[str, Any]:
        """Test a Google API (AIza...) key against the Geocoding API.

        A revoked/invalid key yields status REQUEST_DENIED; a live key yields OK
        or a quota/billing status, both of which confirm the key authenticates.
        """
        try:
            response = requests.get(
                'https://maps.googleapis.com/maps/api/geocode/json',
                params={'address': 'New York', 'key': api_key},
                timeout=10
            )
            data = response.json()
            status = data.get('status')
            if status == 'REQUEST_DENIED':
                return {'valid': False, 'info': None, 'error': data.get('error_message', 'Request denied')}
            if status in ('OK', 'ZERO_RESULTS', 'OVER_QUERY_LIMIT', 'OVER_DAILY_LIMIT'):
                return {
                    'valid': True,
                    'info': {'api': 'geocoding', 'status': status},
                    'error': None
                }
            return {'valid': None, 'info': None, 'error': f'Unexpected status: {status}'}
        except requests.exceptions.Timeout:
            return {'valid': None, 'info': None, 'error': 'Request timed out'}
        except Exception as e:
            return {'valid': None, 'info': None, 'error': str(e)}

    @classmethod
    def auto_detect_key(cls, api_key: str) -> Dict[str, Any]:
        """Try all testers to identify an unknown key type"""
        results = {}
        for key_type in cls.get_supported_types():
            try:
                result = cls.test_key(key_type, api_key)
                if result['valid'] is True:
                    return {'detected_type': key_type, 'result': result}
                results[key_type] = result
            except Exception:
                continue
        return {'detected_type': None, 'result': None, 'tested': list(results.keys())}

    @classmethod
    def test_key(cls, key_type: str, api_key: str) -> Dict[str, Any]:
        """Test an API key based on its type"""
        testers = {
            'openai': cls.test_openai_key,
            'openai_api_key': cls.test_openai_key,
            'openai_project_key': cls.test_openai_key,
            'anthropic': cls.test_anthropic_key,
            'anthropic_api_key': cls.test_anthropic_key,
            'stripe': cls.test_stripe_key,
            'stripe_secret_key': cls.test_stripe_key,
            'stripe_test_key': cls.test_stripe_key,
            'stripe_live_key': cls.test_stripe_key,
            'github': cls.test_github_token,
            'github_token': cls.test_github_token,
            'github_oauth': cls.test_github_token,
            'github_fine_grained': cls.test_github_token,
            'huggingface': cls.test_huggingface_token,
            'huggingface_token': cls.test_huggingface_token,
            'sendgrid': cls.test_sendgrid_key,
            'sendgrid_api': cls.test_sendgrid_key,
            'ngrok': cls.test_ngrok_key,
            'ngrok_api_key': cls.test_ngrok_key,
            # New testers
            'gitlab': cls.test_gitlab_token,
            'gitlab_pat': cls.test_gitlab_token,
            'gitlab_ci_token': cls.test_gitlab_token,
            'groq': cls.test_groq_key,
            'groq_api_key': cls.test_groq_key,
            'cloudflare': cls.test_cloudflare_token,
            'cloudflare_token': cls.test_cloudflare_token,
            # Newly added providers
            'slack': cls.test_slack_token,
            'slack_token': cls.test_slack_token,
            'digitalocean': cls.test_digitalocean_token,
            'digitalocean_token': cls.test_digitalocean_token,
            'npm': cls.test_npm_token,
            'npm_token': cls.test_npm_token,
            'google': cls.test_google_api_key,
            'google_api': cls.test_google_api_key,
        }

        tester = testers.get(key_type.lower())

        if not tester:
            return {
                'valid': None,
                'info': None,
                'error': f'No tester available for key type: {key_type}'
            }

        return tester(api_key)

    @classmethod
    def get_supported_types(cls) -> list:
        """Get list of supported key types for testing"""
        return [
            'openai',
            'anthropic',
            'stripe',
            'github',
            'huggingface',
            'sendgrid',
            'ngrok',
            'gitlab',
            'groq',
            'cloudflare',
            'slack',
            'digitalocean',
            'npm',
            'google',
        ]


# Global instance
api_key_tester = APIKeyTester()
