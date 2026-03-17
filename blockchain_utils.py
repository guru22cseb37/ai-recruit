# blockchain_utils.py
import hashlib
import json
import hmac
import secrets
from datetime import datetime
from typing import Dict, Any, Optional

def create_document_hash(document_data: Dict[str, Any]) -> str:
    """Create a secure hash of document data"""
    # Add timestamp and random salt
    document_copy = document_data.copy()
    document_copy['_timestamp'] = datetime.utcnow().isoformat()
    document_copy['_salt'] = secrets.token_hex(16)
    
    # Convert to JSON string with sorted keys
    json_str = json.dumps(document_copy, sort_keys=True)
    
    # Create SHA-256 hash
    hash_obj = hashlib.sha256()
    hash_obj.update(json_str.encode('utf-8'))
    
    # Add HMAC for additional security
    secret_key = "your-secret-key-change-in-production"  # Change this!
    hmac_obj = hmac.new(
        secret_key.encode('utf-8'),
        json_str.encode('utf-8'),
        hashlib.sha256
    )
    
    # Combine both for stronger verification
    combined_hash = hash_obj.hexdigest() + hmac_obj.hexdigest()[:32]
    
    return combined_hash

def verify_document_hash(document_data: Dict[str, Any], stored_hash: str) -> Dict[str, Any]:
    """Verify if a document has been tampered with"""
    try:
        # Remove any existing blockchain metadata before re-hashing
        verification_data = document_data.copy()
        verification_data.pop('_timestamp', None)
        verification_data.pop('_salt', None)
        
        # Calculate current hash
        current_hash = create_document_hash(verification_data)
        
        # Compare with stored hash
        is_authentic = (current_hash == stored_hash)
        
        # Calculate integrity score
        if is_authentic:
            integrity_score = 100
        else:
            # Calculate similarity percentage
            matches = sum(c1 == c2 for c1, c2 in zip(current_hash[:64], stored_hash[:64]))
            integrity_score = round((matches / 64) * 100, 2)
        
        return {
            'is_authentic': is_authentic,
            'integrity_score': integrity_score,
            'current_hash': current_hash[:16] + '...',
            'stored_hash': stored_hash[:16] + '...',
            'full_current_hash': current_hash,
            'full_stored_hash': stored_hash,
            'verification_time': datetime.utcnow().isoformat(),
            'tampering_detected': not is_authentic
        }
    except Exception as e:
        return {
            'is_authentic': False,
            'integrity_score': 0,
            'error': str(e),
            'verification_time': datetime.utcnow().isoformat()
        }

def analyze_resume_authenticity(resume_content: str, blockchain_hash: str) -> Dict[str, Any]:
    """Analyze resume for authenticity using multiple factors"""
    analysis = {
        'status': 'authentic',
        'score': 100,
        'message': 'Resume appears authentic',
        'details': {},
        'red_flags': [],
        'warnings': []
    }
    
    # 1. Blockchain verification
    text_hash = hashlib.sha256(resume_content.encode()).hexdigest()
    hash_match = text_hash[:32] in blockchain_hash or blockchain_hash[:32] in text_hash
    
    analysis['details']['blockchain_integrity'] = 100 if hash_match else 40
    
    if not hash_match:
        analysis['red_flags'].append('⚠️ Blockchain hash mismatch - document may have been tampered')
        analysis['score'] -= 50
        analysis['status'] = 'suspicious'
    
    # 2. Check for AI-generated patterns
    ai_indicators = [
        'furthermore', 'moreover', 'additionally', 'in addition',
        'consequently', 'as a result', 'for instance', 'in conclusion',
        'it is important to', 'it should be noted', 'needless to say'
    ]
    
    content_lower = resume_content.lower()
    ai_count = sum(1 for ind in ai_indicators if ind in content_lower)
    ai_score = max(0, 100 - (ai_count * 10))
    analysis['details']['ai_generation_patterns'] = ai_score
    
    if ai_score < 60:
        analysis['warnings'].append('🤖 Content shows patterns consistent with AI generation')
        analysis['score'] -= 15
    elif ai_score < 80:
        analysis['warnings'].append('⚠️ Some sections may be AI-generated')
        analysis['score'] -= 5
    
    # 3. Check for template usage
    template_sections = [
        'professional summary', 'work experience', 'education',
        'skills', 'certifications', 'achievements', 'contact'
    ]
    
    section_count = sum(1 for section in template_sections if section in content_lower)
    template_score = min(100, section_count * 20)
    analysis['details']['template_structure'] = template_score
    
    if section_count < 3:
        analysis['warnings'].append('📋 Resume lacks standard sections - may be incomplete')
        analysis['score'] -= 10
    
    # 4. Check for suspicious patterns
    suspicious_patterns = [
        r'references? available upon request',
        r'professional experience summary',
        r'skills highlights',
        r'objective:',
        r'seek(?:ing)? a (?:position|role|opportunity)'
    ]
    
    import re
    suspicious_count = 0
    for pattern in suspicious_patterns:
        if re.search(pattern, content_lower):
            suspicious_count += 1
    
    analysis['details']['suspicious_patterns'] = max(0, 100 - (suspicious_count * 25))
    
    if suspicious_count > 2:
        analysis['red_flags'].append('🚩 Multiple suspicious patterns detected')
        analysis['score'] -= 25
        if analysis['status'] == 'authentic':
            analysis['status'] = 'suspicious'
    elif suspicious_count > 0:
        analysis['warnings'].append('⚠️ Found potentially templated language')
        analysis['score'] -= 10
    
    # Calculate final score and status
    analysis['score'] = max(0, min(100, round(analysis['score'])))
    
    if analysis['score'] < 50:
        analysis['status'] = 'fake'
        analysis['message'] = '❌ Resume shows strong signs of being fake or heavily manipulated'
    elif analysis['score'] < 75:
        analysis['status'] = 'suspicious'
        analysis['message'] = '⚠️ Resume shows some suspicious characteristics'
    else:
        analysis['message'] = '✅ Resume appears authentic based on multiple factors'
    
    return analysis