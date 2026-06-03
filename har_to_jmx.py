import json
import re
from datetime import datetime
from urllib.parse import urlparse


# ── Static asset extensions to skip ──────────────────────────
SKIP_EXTENSIONS = {
    '.js', '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg',
    '.ico', '.woff', '.woff2', '.ttf', '.eot', '.map',
    '.webp', '.mp4', '.mp3', '.pdf', '.zip', '.gz'
}

SKIP_DOMAINS = {'google-analytics.com', 'googletagmanager.com', 'facebook.com',
                'twitter.com', 'doubleclick.net', 'analytics', 'cdn.'}


def is_static_asset(url, content_type=""):
    """Check if a URL is a static asset to skip"""
    parsed = urlparse(url)
    path = parsed.path.lower()

    for ext in SKIP_EXTENSIONS:
        if path.endswith(ext):
            return True

    for domain in SKIP_DOMAINS:
        if domain in parsed.netloc.lower():
            return True

    static_types = ['image/', 'font/', 'text/css', 'javascript']
    for t in static_types:
        if t in content_type.lower():
            return True

    return False


def extract_base_url(entries):
    """Extract base URL from HAR entries"""
    if not entries:
        return "localhost", "https", 443

    first_url = entries[0].get("request", {}).get("url", "")
    parsed = urlparse(first_url)

    host = parsed.netloc
    scheme = parsed.scheme
    port = parsed.port

    if not port:
        port = 443 if scheme == "https" else 80

    # Remove port from host if present
    if ":" in host:
        host = host.split(":")[0]

    return host, scheme, port


def detect_dynamic_values(body_text, response_text=""):
    """Detect potential correlation points"""
    correlations = []

    token_patterns = [
        ("auth_token",    r'"(?:token|accessToken|access_token|authToken|jwt)"\s*:\s*"([^"]{10,})"'),
        ("refresh_token", r'"(?:refreshToken|refresh_token)"\s*:\s*"([^"]{10,})"'),
        ("session_id",    r'"(?:sessionId|session_id|sid)"\s*:\s*"([^"]+)"'),
        ("csrf_token",    r'"(?:csrf|csrfToken|_csrf|X-CSRF-Token)"\s*:\s*"([^"]+)"'),
        ("user_id",       r'"(?:userId|user_id|uid|id)"\s*:\s*"?(\d+|[a-f0-9\-]{8,})"?'),
        ("order_id",      r'"(?:orderId|order_id|transactionId)"\s*:\s*"?([^",}]+)"?'),
        ("customer_no",   r'"(?:customerNo|customerId|customer_no)"\s*:\s*(\d+)'),
    ]

    for var_name, pattern in token_patterns:
        if re.search(pattern, response_text, re.IGNORECASE):
            match = re.search(pattern, response_text, re.IGNORECASE)
            if match:
                correlations.append({
                    "variable_name": var_name,
                    "pattern": pattern,
                    "sample_value": match.group(1)[:20] + "..." if len(match.group(1)) > 20 else match.group(1),
                })

    return correlations


def parse_har(har_content, include_static=False):
    """
    Parse HAR file and extract API endpoints
    Returns list of endpoint dicts ready for JMX generation
    """
    try:
        har_data = json.loads(har_content) if isinstance(har_content, str) else har_content
    except json.JSONDecodeError as e:
        return None, f"Invalid HAR JSON: {str(e)}"

    entries = har_data.get("log", {}).get("entries", [])
    if not entries:
        return None, "No entries found in HAR file"

    base_host, base_scheme, base_port = extract_base_url(entries)
    endpoints = []
    seen_paths = set()

    for entry in entries:
        request  = entry.get("request", {})
        response = entry.get("response", {})

        url     = request.get("url", "")
        method  = request.get("method", "GET").upper()
        headers = request.get("headers", [])
        post_data = request.get("postData", {})
        resp_content = response.get("content", {})
        resp_status  = response.get("status", 200)

        # Get content type
        content_type = ""
        resp_content_type = ""
        for h in headers:
            if h.get("name", "").lower() == "content-type":
                content_type = h.get("value", "")
        for h in response.get("headers", []):
            if h.get("name", "").lower() == "content-type":
                resp_content_type = h.get("value", "")

        # Skip static assets
        if not include_static and is_static_asset(url, content_type):
            continue

        # Skip non-2xx/3xx (errors during recording)
        if resp_status >= 400:
            continue

        parsed_url = urlparse(url)
        path = parsed_url.path
        if parsed_url.query:
            path += "?" + parsed_url.query

        # Deduplicate same method+path
        dedup_key = f"{method}:{parsed_url.path}"
        if dedup_key in seen_paths:
            continue
        seen_paths.add(dedup_key)

        # Extract request body
        body = ""
        if post_data:
            body = post_data.get("text", "")
            # Try to format as JSON
            try:
                body_json = json.loads(body)
                body = json.dumps(body_json, indent=2)
            except:
                pass

        # Extract important headers
        important_headers = {}
        skip_headers = {'host', 'content-length', 'connection', 'accept-encoding',
                       'user-agent', 'sec-fetch', 'sec-ch', 'cache-control'}
        for h in headers:
            h_name = h.get("name", "").lower()
            if not h_name.startswith(":") and h_name not in skip_headers:
                important_headers[h.get("name")] = h.get("value", "")

        # Extract response sample for correlation detection
        response_sample = ""
        resp_text = resp_content.get("text", "")
        if resp_text and "json" in resp_content_type.lower():
            try:
                resp_json = json.loads(resp_text)
                response_sample = json.dumps(resp_json, indent=2)[:500]
            except:
                response_sample = resp_text[:300]

        # Detect correlations from response
        correlations = detect_dynamic_values(body, resp_text)

        # Generate endpoint name from path
        path_parts = [p for p in parsed_url.path.split("/") if p]
        name = " ".join(path_parts[-2:]).title() if path_parts else "Request"
        name = f"{method} {name}"

        # Detect if GraphQL
        ep_type = "GraphQL" if "graphql" in parsed_url.path.lower() else "REST"

        endpoints.append({
            "name": name[:60],
            "path": path,
            "method": method,
            "body": body,
            "response_sample": response_sample,
            "content_type": content_type or "application/json",
            "endpoint_type": ep_type,
            "headers": important_headers,
            "response_status": resp_status,
            "correlations_detected": correlations,
            "url": url,
        })

    return endpoints, None


def generate_jmx_from_har(endpoints, config):
    """Generate complete JMX from parsed HAR endpoints"""
    plan_name        = config.get("plan_name", "HAR Performance Test")
    base_url         = config.get("base_url", "localhost")
    port             = config.get("port", 443)
    protocol         = config.get("protocol", "https")
    threads          = config.get("threads", 10)
    ramp_up          = config.get("ramp_up", 30)
    duration         = config.get("duration", 300)
    think_time       = config.get("think_time", 1000)
    response_timeout = config.get("response_timeout", 30000)
    connect_timeout  = config.get("connect_timeout", 10000)
    enable_assertions = config.get("enable_assertions", True)
    auth_token       = config.get("auth_token", "")
    ts               = datetime.now().strftime("%Y%m%d_%H%M%S")

    # Collect all correlations
    all_correlations = []
    for ep in endpoints:
        for corr in ep.get("correlations_detected", []):
            corr["source_request"] = ep["name"]
            all_correlations.append(corr)

    # Build header XML
    base_headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if auth_token:
        base_headers["Authorization"] = f"Bearer {auth_token}"

    header_xml = "".join([
        f'<elementProp name="" elementType="Header">'
        f'<stringProp name="Header.name">{k}</stringProp>'
        f'<stringProp name="Header.value">{v}</stringProp>'
        f'</elementProp>'
        for k, v in base_headers.items()
    ])

    # Build samplers
    samplers_xml = ""
    for idx, ep in enumerate(endpoints):
        ep_name   = ep.get("name", f"Request {idx+1}")
        ep_path   = ep.get("path", "/")
        ep_method = ep.get("method", "GET")
        ep_body   = ep.get("body", "")
        ep_type   = ep.get("endpoint_type", "REST")
        use_body  = ep_method in ["POST", "PUT", "PATCH"] and ep_body

        body_xml = ""
        if use_body:
            # Escape special XML chars
            safe_body = ep_body.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            body_xml = f'''
          <Arguments guiclass="HTTPArgumentsPanel" testclass="Arguments" enabled="true">
            <collectionProp name="Arguments.arguments">
              <elementProp name="" elementType="HTTPArgument">
                <boolProp name="HTTPArgument.always_encode">false</boolProp>
                <stringProp name="Argument.value">{safe_body}</stringProp>
                <stringProp name="Argument.metadata">=</stringProp>
              </elementProp>
            </collectionProp>
          </Arguments><hashTree/>'''

        # Extractors for this endpoint
        extractors_xml = ""
        for corr in ep.get("correlations_detected", []):
            vn = corr["variable_name"]
            pattern = corr["pattern"].replace("&", "&amp;")
            extractors_xml += f'''
          <!-- RegEx Extract: ${{{vn}}} from {ep_name} -->
          <RegexExtractor guiclass="RegexExtractorGui" testclass="RegexExtractor" testname="Extract - {vn}" enabled="true">
            <stringProp name="RegexExtractor.referenceName">{vn}</stringProp>
            <stringProp name="RegexExtractor.regex">{pattern}</stringProp>
            <stringProp name="RegexExtractor.template">$1$</stringProp>
            <stringProp name="RegexExtractor.default">NOT_FOUND_{vn.upper()}</stringProp>
            <stringProp name="RegexExtractor.match_no">1</stringProp>
            <stringProp name="RegexExtractor.useHeaders">false</stringProp>
          </RegexExtractor>
          <hashTree/>'''

        assertions_xml = ""
        if enable_assertions:
            assertions_xml = f'''
          <ResponseAssertion guiclass="AssertionGui" testclass="ResponseAssertion" testname="Assert 2xx - {ep_name}" enabled="true">
            <collectionProp name="Asserion.test_strings">
              <stringProp name="49586">200</stringProp>
              <stringProp name="49587">201</stringProp>
              <stringProp name="49588">204</stringProp>
            </collectionProp>
            <stringProp name="Assertion.test_field">Assertion.response_code</stringProp>
            <boolProp name="Assertion.assume_success">false</boolProp>
            <intProp name="Assertion.test_type">40</intProp>
          </ResponseAssertion><hashTree/>
          <DurationAssertion guiclass="DurationAssertionGui" testclass="DurationAssertion" testname="SLA - {ep_name}" enabled="true">
            <stringProp name="DurationAssertion.duration">{response_timeout}</stringProp>
          </DurationAssertion><hashTree/>'''

        samplers_xml += f'''
        <!-- {idx+1}. {ep_name} [{ep_type}] -->
        <HTTPSamplerProxy guiclass="HttpTestSampleGui" testclass="HTTPSamplerProxy" testname="{ep_name}" enabled="true">
          <elementProp name="HTTPsampler.Arguments" elementType="Arguments" guiclass="HTTPArgumentsPanel" testclass="Arguments" enabled="true">
            <collectionProp name="Arguments.arguments"/>
          </elementProp>
          <stringProp name="HTTPSampler.path">{ep_path}</stringProp>
          <boolProp name="HTTPSampler.follow_redirects">true</boolProp>
          <stringProp name="HTTPSampler.method">{ep_method}</stringProp>
          <boolProp name="HTTPSampler.use_keepalive">true</boolProp>
          <boolProp name="HTTPSampler.postBodyRaw">{"true" if use_body else "false"}</boolProp>
          <stringProp name="HTTPSampler.connect_timeout">{connect_timeout}</stringProp>
          <stringProp name="HTTPSampler.response_timeout">{response_timeout}</stringProp>
        </HTTPSamplerProxy>
        <hashTree>
          {body_xml}
          {extractors_xml}
          {assertions_xml}
          <GaussianRandomTimer guiclass="GaussianRandomTimerGui" testclass="GaussianRandomTimer" testname="Think Time" enabled="true">
            <stringProp name="ConstantTimer.delay">${{THINK_TIME}}</stringProp>
            <stringProp name="RandomTimer.range">200</stringProp>
          </GaussianRandomTimer>
          <hashTree/>
        </hashTree>'''

    return f'''<?xml version="1.0" encoding="UTF-8"?>
<jmeterTestPlan version="1.2" properties="5.0" jmeter="5.6.3">
  <hashTree>
    <TestPlan guiclass="TestPlanGui" testclass="TestPlan" testname="{plan_name}" enabled="true">
      <stringProp name="TestPlan.comments">Generated from HAR Recording | Sagar Chaudhary | {ts}</stringProp>
      <boolProp name="TestPlan.functional_mode">false</boolProp>
      <boolProp name="TestPlan.serialize_threadgroups">false</boolProp>
      <elementProp name="TestPlan.arguments" elementType="Arguments" guiclass="ArgumentsPanel" testclass="Arguments" testname="User Defined Variables" enabled="true">
        <collectionProp name="Arguments.arguments">
          <elementProp name="BASE_URL" elementType="Argument"><stringProp name="Argument.name">BASE_URL</stringProp><stringProp name="Argument.value">{base_url}</stringProp><stringProp name="Argument.metadata">=</stringProp></elementProp>
          <elementProp name="PORT" elementType="Argument"><stringProp name="Argument.name">PORT</stringProp><stringProp name="Argument.value">{port}</stringProp><stringProp name="Argument.metadata">=</stringProp></elementProp>
          <elementProp name="PROTOCOL" elementType="Argument"><stringProp name="Argument.name">PROTOCOL</stringProp><stringProp name="Argument.value">{protocol}</stringProp><stringProp name="Argument.metadata">=</stringProp></elementProp>
          <elementProp name="THINK_TIME" elementType="Argument"><stringProp name="Argument.name">THINK_TIME</stringProp><stringProp name="Argument.value">{think_time}</stringProp><stringProp name="Argument.metadata">=</stringProp></elementProp>
        </collectionProp>
      </elementProp>
    </TestPlan>
    <hashTree>
      <ThreadGroup guiclass="ThreadGroupGui" testclass="ThreadGroup" testname="Thread Group" enabled="true">
        <stringProp name="ThreadGroup.on_sample_error">continue</stringProp>
        <elementProp name="ThreadGroup.main_controller" elementType="LoopController" guiclass="LoopControlPanel" testclass="LoopController" enabled="true">
          <boolProp name="LoopController.continue_forever">false</boolProp>
          <intProp name="LoopController.loops">-1</intProp>
        </elementProp>
        <stringProp name="ThreadGroup.num_threads">{threads}</stringProp>
        <stringProp name="ThreadGroup.ramp_time">{ramp_up}</stringProp>
        <boolProp name="ThreadGroup.scheduler">true</boolProp>
        <stringProp name="ThreadGroup.duration">{duration}</stringProp>
        <stringProp name="ThreadGroup.delay">0</stringProp>
      </ThreadGroup>
      <hashTree>
        <ConfigTestElement guiclass="HttpDefaultsGui" testclass="ConfigTestElement" testname="HTTP Request Defaults" enabled="true">
          <elementProp name="HTTPsampler.Arguments" elementType="Arguments" guiclass="HTTPArgumentsPanel" testclass="Arguments" enabled="true"><collectionProp name="Arguments.arguments"/></elementProp>
          <stringProp name="HTTPSampler.domain">${{BASE_URL}}</stringProp>
          <stringProp name="HTTPSampler.port">${{PORT}}</stringProp>
          <stringProp name="HTTPSampler.protocol">${{PROTOCOL}}</stringProp>
          <stringProp name="HTTPSampler.connect_timeout">{connect_timeout}</stringProp>
          <stringProp name="HTTPSampler.response_timeout">{response_timeout}</stringProp>
        </ConfigTestElement><hashTree/>
        <CookieManager guiclass="CookiePanel" testclass="CookieManager" testname="HTTP Cookie Manager" enabled="true">
          <collectionProp name="CookieManager.cookies"/>
          <boolProp name="CookieManager.clearEachIteration">true</boolProp>
        </CookieManager><hashTree/>
        <CacheManager guiclass="CacheManagerGui" testclass="CacheManager" testname="HTTP Cache Manager" enabled="true">
          <boolProp name="clearEachIteration">true</boolProp>
        </CacheManager><hashTree/>
        <HeaderManager guiclass="HeaderPanel" testclass="HeaderManager" testname="HTTP Header Manager" enabled="true">
          <collectionProp name="HeaderManager.headers">{header_xml}</collectionProp>
        </HeaderManager><hashTree/>
        {samplers_xml}
        <ResultCollector guiclass="SummaryReport" testclass="ResultCollector" testname="Summary Report" enabled="true">
          <boolProp name="ResultCollector.error_logging">false</boolProp>
          <objProp><name>saveConfig</name><value class="SampleSaveConfiguration"><time>true</time><latency>true</latency><timestamp>true</timestamp><success>true</success><label>true</label><code>true</code><message>true</message><threadName>true</threadName><bytes>true</bytes><sentBytes>true</sentBytes><url>true</url><threadCounts>true</threadCounts><connectTime>true</connectTime></value></objProp>
          <stringProp name="filename">results_{ts}.jtl</stringProp>
        </ResultCollector><hashTree/>
        <ResultCollector guiclass="StatVisualizer" testclass="ResultCollector" testname="Aggregate Report" enabled="true">
          <boolProp name="ResultCollector.error_logging">false</boolProp>
          <objProp><name>saveConfig</name><value class="SampleSaveConfiguration"><time>true</time><latency>true</latency><timestamp>true</timestamp><success>true</success><label>true</label><code>true</code><message>true</message></value></objProp>
          <stringProp name="filename"></stringProp>
        </ResultCollector><hashTree/>
        <BackendListener guiclass="BackendListenerGui" testclass="BackendListener" testname="Datadog Backend Listener" enabled="false">
          <elementProp name="arguments" elementType="Arguments" guiclass="ArgumentsPanel" testclass="Arguments" enabled="true">
            <collectionProp name="Arguments.arguments">
              <elementProp name="host" elementType="Argument"><stringProp name="Argument.name">host</stringProp><stringProp name="Argument.value">statsd.datadoghq.com</stringProp><stringProp name="Argument.metadata">=</stringProp></elementProp>
              <elementProp name="port" elementType="Argument"><stringProp name="Argument.name">port</stringProp><stringProp name="Argument.value">8125</stringProp><stringProp name="Argument.metadata">=</stringProp></elementProp>
            </collectionProp>
          </elementProp>
          <stringProp name="classname">kg.apc.jmeter.reporters.GraphiteBackendListenerClient</stringProp>
        </BackendListener><hashTree/>
      </hashTree>
    </hashTree>
  </hashTree>
</jmeterTestPlan>'''
