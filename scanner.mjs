/** Safe offline pattern scanner: reads text, never executes or uploads it. */
export const SAMPLE_TEXT = `# DEMO ONLY — not an actual cloud scan
resource "aws_security_group_rule" "public_ssh" {
  from_port = 22
  to_port   = 22
  cidr_blocks = ["0.0.0.0/0"]
}
# Excessive IAM privileges
{ "Effect": "Allow", "Action": "*", "Resource": "*" }
# Privileged container
securityContext:\n  privileged: true`;

export function inspectText(source) {
  const rules = [
    {
      id:'EXPOSED-PORT', regex: /(?:0\.0\.0\.0\/0|::\/0)[\s\S]{0,300}(?:22|3389)|(?:22|3389)[\s\S]{0,300}(?:0\.0\.0\.0\/0|::\/0)/i,
      title:'Public administrative port exposure', severity:'CRITICAL', category:'Network', description:'Text suggests SSH or RDP could be reachable from the public internet.', recommendation:'Restrict inbound rules to trusted addresses and use a VPN or managed access channel.'
    },
    {
      id:'PUBLIC-NET', regex: /(?:0\.0\.0\.0\/0|::\/0)/,
      title:'Unrestricted network CIDR', severity:'HIGH', category:'Network', description:'A public-anywhere CIDR appeared in the configuration.', recommendation:'Review the associated port and narrow access to the smallest necessary CIDR.'
    },
    {
      id:'WILDCARD-IAM', regex: /["']?Action["']?\s*[:=]\s*["']\*["'][\s\S]{0,250}["']?Resource["']?\s*[:=]\s*["']\*["']|["']?Resource["']?\s*[:=]\s*["']\*["'][\s\S]{0,250}["']?Action["']?\s*[:=]\s*["']\*["']/i,
      title:'Wildcard IAM permissions', severity:'HIGH', category:'Identity', description:'A policy appears to grant permissions to all actions and all resources.', recommendation:'Specify the required actions and resource identifiers using least privilege.'
    },
    {
      id:'PRIVILEGED', regex: /privileged\s*[:=]\s*true/i,
      title:'Privileged container configuration', severity:'HIGH', category:'Containers', description:'The configuration enables a privileged container.', recommendation:'Remove privileged mode and grant only necessary individual Linux capabilities.'
    },
    {
      id:'PLAINTEXT', regex: /(?:password|api_key|secret_key)\s*[:=]\s*["'][^"'\r\n]{4,}["']/i,
      title:'Possible hard-coded credential', severity:'MEDIUM', category:'Secrets', description:'A credential-like value may be embedded in configuration text. The value was not stored.', recommendation:'Replace hard-coded credentials with an appropriate secrets-management mechanism.'
    },
    {
      id:'TLS-LEGACY', regex: /\b(?:TLSv?1[._]0|SSLv?3|TLSv?1[._]1)\b/i,
      title:'Legacy TLS protocol', severity:'MEDIUM', category:'Encryption', description:'An outdated transport-security protocol was referenced.', recommendation:'Require TLS 1.2 or 1.3 and disable legacy protocol negotiation.'
    },
    {
      id:'PUBLIC-BUCKET', regex: /(?:public-read|allusers|block_public_acls\s*[:=]\s*false)/i,
      title:'Possible publicly accessible storage', severity:'MEDIUM', category:'Storage', description:'A setting suggests public object storage or disabled public access protections.', recommendation:'Enable block-public-access controls and confirm the intended access policy.'
    },
  ];
  // Port exposure is more specific than the CIDR-only check; avoid duplicated findings.
  const detected = rules.filter(rule => rule.regex.test(source));
  if (detected.some(rule => rule.id === 'EXPOSED-PORT')) return detected.filter(rule => rule.id !== 'PUBLIC-NET');
  return detected;
}
