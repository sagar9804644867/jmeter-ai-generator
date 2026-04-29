import streamlit as st
import json
import re
from datetime import datetime

st.set_page_config(page_title="JMeter AI Script Generator", page_icon="🔧", layout="wide", initial_sidebar_state="expanded")

st.markdown("""
<style>
    .stApp { background-color: #0a0f1e; }
    .main  { background-color: #0a0f1e; }
    div[data-testid="stSidebar"] { background-color: #0d1526; border-right: 1px solid #1e3a5f; }
    .section-header { font-size: 1.1rem; font-weight: 600; color: #22d3ee; border-bottom: 1px solid #2d4a6e; padding-bottom: 8px; margin: 20px 0 15px 0; }
    .corr-badge { display: inline-block; padding: 3px 10px; border-radius: 12px; font-size: 0.75rem; font-weight: 600; margin: 2px; }
    .badge-json  { background: #052e16; color: #22c55e; border: 1px solid #22c55e; }
    .badge-regex { background: #1e1b4b; color: #a78bfa; border: 1px solid #a78bfa; }
    .badge-xpath { background: #172554; color: #60a5fa; border: 1px solid #60a5fa; }
    .badge-csrf  { background: #450a0a; color: #f87171; border: 1px solid #f87171; }
    .badge-chain { background: #1c1917; color: #fb923c; border: 1px solid #fb923c; }
    h1, h2, h3 { color: #e2e8f0 !important; }
    .stTextArea textarea { background-color: #1a2035 !important; color: #e2e8f0 !important; }
    .stTextInput input  { background-color: #1a2035 !important; color: #e2e8f0 !important; }
</style>
""", unsafe_allow_html=True)

TOKEN_PATTERNS = [
    {"name": "auth_token",     "keys": ["token","accessToken","access_token","authToken","jwt","idToken","id_token"], "type": "JSON", "scope": "AUTH"},
    {"name": "refresh_token",  "keys": ["refreshToken","refresh_token"],                                              "type": "JSON", "scope": "SESSION"},
    {"name": "session_id",     "keys": ["sessionId","session_id","sid","JSESSIONID","PHPSESSID"],                    "type": "JSON", "scope": "SESSION"},
    {"name": "csrf_token",     "keys": ["csrf","csrfToken","csrf_token","_csrf","X-CSRF-Token","csrfmiddlewaretoken"],"type": "REGEX","scope": "CSRF"},
    {"name": "user_id",        "keys": ["userId","user_id","uid","accountId","customerId"],                          "type": "JSON", "scope": "CHAIN"},
    {"name": "order_id",       "keys": ["orderId","order_id","transactionId","txnId"],                               "type": "JSON", "scope": "CHAIN"},
    {"name": "correlation_id", "keys": ["correlationId","requestId","traceId"],                                      "type": "JSON", "scope": "CHAIN"},
    {"name": "account_id",     "keys": ["accountId","account_id","acctId"],                                          "type": "JSON", "scope": "CHAIN"},
    {"name": "client_id",      "keys": ["clientId","client_id"],                                                     "type": "JSON", "scope": "CHAIN"},
    {"name": "otp_code",       "keys": ["otp","otpCode","verificationCode","pin"],                                   "type": "JSON", "scope": "CHAIN"},
]

def _find_path(obj, target_key, current_path):
    if isinstance(obj, dict):
        for k, v in obj.items():
            new_path = f"{current_path}.{k}"
            if k == target_key:
                return new_path
            result = _find_path(v, target_key, new_path)
            if result:
                return result
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            result = _find_path(item, target_key, f"{current_path}[{i}]")
            if result:
                return result
    return None

def find_json_path(response_text, key):
    try:
        resp = json.loads(response_text)
        path = _find_path(resp, key, "$")
        return path or f"$.{key}"
    except:
        return f"$.{key}"

def generate_regex(key):
    base = f'"{key}"\\s*:\\s*"([^"]+)"'
    overrides = {
        "csrf": r'name="_csrf"\s+content="([^"]+)"',
        "csrfToken": r'"csrfToken"\s*:\s*"([^"]+)"',
        "X-CSRF-Token": r'X-CSRF-Token["\s:]+([A-Za-z0-9_\-\.]+)',
    }
    return overrides.get(key, base)

def generate_xpath(key):
    return f"//*[@name='{key}']/@value | //*[@id='{key}']/text()"

def detect_correlations(endpoints):
    correlations = []
    used_vars = set()
    for i, ep in enumerate(endpoints):
        ep_name = ep.get("name", f"Request_{i+1}")
        ep_resp = ep.get("response_sample", "")
        ep_path = ep.get("path", "")
        ep_content = ep.get("content_type", "application/json")

        for pattern in TOKEN_PATTERNS:
            for key in pattern["keys"]:
                found = ep_resp and key.lower() in ep_resp.lower()
                if not found:
                    continue
                var_name = pattern["name"]
                if var_name in used_vars:
                    continue
                json_path = find_json_path(ep_resp, key) if ep_resp else f"$.{key}"
                chain_targets = []
                for j, nep in enumerate(endpoints):
                    if j > i:
                        nb = nep.get("body","") + nep.get("path","")
                        if f"${{{var_name}}}" in nb or key in nb:
                            chain_targets.append(nep.get("name", f"Request_{j+1}"))
                used_vars.add(var_name)
                correlations.append({
                    "source_request": ep_name, "source_index": i,
                    "variable_name": var_name, "json_path": json_path,
                    "regex_pattern": generate_regex(key),
                    "xpath_pattern": generate_xpath(key),
                    "extractor_type": pattern["type"], "scope": pattern["scope"],
                    "chain_targets": chain_targets,
                    "used_downstream": len(chain_targets) > 0,
                    "content_type": ep_content,
                })

        # CSRF from HTML
        if ep_resp and any(c in ep_resp.lower() for c in ["csrf","_token","authenticity_token"]):
            if "csrf_token" not in used_vars:
                used_vars.add("csrf_token")
                correlations.append({
                    "source_request": ep_name, "source_index": i,
                    "variable_name": "csrf_token",
                    "json_path": "$.csrf_token",
                    "regex_pattern": r'name="_csrf"\s+content="([^"]+)"',
                    "xpath_pattern": "//input[@name='_csrf']/@value",
                    "extractor_type": "REGEX", "scope": "CSRF",
                    "chain_targets": [e.get("name","") for k,e in enumerate(endpoints) if k>i],
                    "used_downstream": True, "content_type": ep_content,
                })

        # Path variable detection
        path_vars = re.findall(r'\$\{(\w+)\}|\{(\w+)\}', ep_path)
        for match in path_vars:
            var = match[0] or match[1]
            if var and var not in used_vars:
                used_vars.add(var)
                correlations.append({
                    "source_request": "CSV / Previous Request", "source_index": -1,
                    "variable_name": var, "json_path": f"$.{var}",
                    "regex_pattern": generate_regex(var),
                    "xpath_pattern": generate_xpath(var),
                    "extractor_type": "CSV", "scope": "CHAIN",
                    "chain_targets": [ep_name], "used_downstream": True,
                    "content_type": "application/json",
                })
    return correlations

def generate_jmx(config, correlations):
    plan_name        = config.get("plan_name","Performance Test Plan")
    base_url         = config.get("base_url","localhost")
    port             = config.get("port",443)
    protocol         = config.get("protocol","https")
    threads          = config.get("threads",10)
    ramp_up          = config.get("ramp_up",30)
    duration         = config.get("duration",300)
    think_time       = config.get("think_time",1000)
    endpoints        = config.get("endpoints",[])
    headers          = config.get("headers",{})
    auth_type        = config.get("auth_type","None")
    auth_token       = config.get("auth_token","")
    enable_assertions= config.get("enable_assertions",True)
    enable_csv       = config.get("enable_csv",False)
    csv_file         = config.get("csv_file","testdata.csv")
    csv_vars         = config.get("csv_vars","username,password")
    response_timeout = config.get("response_timeout",30000)
    connect_timeout  = config.get("connect_timeout",10000)
    ts               = datetime.now().strftime("%Y%m%d_%H%M%S")

    corr_map = {}
    for c in correlations:
        idx = c["source_index"]
        corr_map.setdefault(idx, []).append(c)

    all_headers = {**headers, "Content-Type":"application/json", "Accept":"application/json"}
    if auth_type == "Bearer Token" and auth_token:
        all_headers["Authorization"] = f"Bearer {auth_token}"
    elif auth_type == "API Key" and auth_token:
        all_headers["x-api-key"] = auth_token

    header_xml = "".join([f'\n          <elementProp name="" elementType="Header"><stringProp name="Header.name">{k}</stringProp><stringProp name="Header.value">{v}</stringProp></elementProp>' for k,v in all_headers.items()])

    csv_xml = ""
    if enable_csv:
        csv_xml = f'''
      <CSVDataSet guiclass="TestBeanGUI" testclass="CSVDataSet" testname="CSV Data Set" enabled="true">
        <stringProp name="delimiter">,</stringProp><stringProp name="fileEncoding">UTF-8</stringProp>
        <stringProp name="filename">{csv_file}</stringProp><boolProp name="ignoreFirstLine">true</boolProp>
        <boolProp name="recycle">true</boolProp><stringProp name="shareMode">shareMode.all</stringProp>
        <boolProp name="stopThread">false</boolProp><stringProp name="variableNames">{csv_vars}</stringProp>
      </CSVDataSet><hashTree/>'''

    samplers_xml = ""
    for idx, ep in enumerate(endpoints):
        ep_name   = ep.get("name", f"Request {idx+1}")
        ep_path   = ep.get("path", "/")
        ep_method = ep.get("method", "GET")
        ep_body   = ep.get("body", "")
        use_body  = ep_method in ["POST","PUT","PATCH"] and ep_body

        body_xml = ""
        if use_body:
            body_xml = f'''
          <Arguments guiclass="HTTPArgumentsPanel" testclass="Arguments" enabled="true">
            <collectionProp name="Arguments.arguments">
              <elementProp name="" elementType="HTTPArgument">
                <boolProp name="HTTPArgument.always_encode">false</boolProp>
                <stringProp name="Argument.value">{ep_body}</stringProp>
                <stringProp name="Argument.metadata">=</stringProp>
              </elementProp>
            </collectionProp>
          </Arguments><hashTree/>'''

        extractors_xml = ""
        for corr in corr_map.get(idx, []):
            vn = corr["variable_name"]
            if corr["extractor_type"] == "JSON":
                extractors_xml += f'''
          <!-- JSON Extractor: ${{{vn}}} [{corr["scope"]}] — chains to: {", ".join(corr["chain_targets"][:3])} -->
          <JSONPathExtractor guiclass="JSONPathExtractorGui" testclass="JSONPathExtractor" testname="JSON - {vn}" enabled="true">
            <stringProp name="JSONPathExtractor.referenceName">{vn}</stringProp>
            <stringProp name="JSONPathExtractor.jsonPathExprs">{corr["json_path"]}</stringProp>
            <stringProp name="JSONPathExtractor.defaultValues">NOT_FOUND_{vn.upper()}</stringProp>
            <stringProp name="JSONPathExtractor.match_no">0</stringProp>
            <stringProp name="scope">all</stringProp>
          </JSONPathExtractor><hashTree/>'''
            elif corr["extractor_type"] == "REGEX":
                extractors_xml += f'''
          <!-- RegEx Extractor: ${{{vn}}} [{corr["scope"]}] -->
          <RegexExtractor guiclass="RegexExtractorGui" testclass="RegexExtractor" testname="RegEx - {vn}" enabled="true">
            <stringProp name="RegexExtractor.referenceName">{vn}</stringProp>
            <stringProp name="RegexExtractor.regex">{corr["regex_pattern"]}</stringProp>
            <stringProp name="RegexExtractor.template">$1$</stringProp>
            <stringProp name="RegexExtractor.default">NOT_FOUND_{vn.upper()}</stringProp>
            <stringProp name="RegexExtractor.match_no">1</stringProp>
            <stringProp name="RegexExtractor.useHeaders">false</stringProp>
          </RegexExtractor><hashTree/>'''

            if corr["scope"] == "CSRF":
                extractors_xml += f'''
          <!-- XPath Extractor: ${{{vn}}} [CSRF-HTML fallback] -->
          <XPathExtractor guiclass="XPathExtractorGui" testclass="XPathExtractor" testname="XPath - {vn}" enabled="true">
            <stringProp name="XPathExtractor.refname">{vn}_xpath</stringProp>
            <stringProp name="XPathExtractor.xpathQuery">{corr["xpath_pattern"]}</stringProp>
            <stringProp name="XPathExtractor.default">NOT_FOUND</stringProp>
            <boolProp name="XPathExtractor.validate">false</boolProp>
            <boolProp name="XPathExtractor.tolerant">true</boolProp>
            <stringProp name="scope">all</stringProp>
          </XPathExtractor><hashTree/>'''

            if corr["used_downstream"]:
                extractors_xml += f'''
          <!-- Chain Validator: ${{{vn}}} → {", ".join(corr["chain_targets"][:2])} -->
          <JSR223Assertion guiclass="TestBeanGUI" testclass="JSR223Assertion" testname="Chain Validate - {vn}" enabled="true">
            <stringProp name="cacheKey">true</stringProp>
            <stringProp name="script">
def v = vars.get("{vn}")
if (v == null || v.startsWith("NOT_FOUND")) {{
    AssertionResult.setFailure(true)
    AssertionResult.setFailureMessage("Correlation FAILED: {vn} not extracted. Check response structure.")
    log.error("CORR FAIL: {vn} = " + v)
}} else {{
    log.info("CORR OK: {vn} = " + v.take(30) + "...")
}}
            </stringProp>
            <stringProp name="scriptLanguage">groovy</stringProp>
          </JSR223Assertion><hashTree/>'''

        assertions_xml = ""
        if enable_assertions:
            assertions_xml = f'''
          <ResponseAssertion guiclass="AssertionGui" testclass="ResponseAssertion" testname="Assert 2xx - {ep_name}" enabled="true">
            <collectionProp name="Asserion.test_strings"><stringProp name="49586">200</stringProp><stringProp name="49587">201</stringProp></collectionProp>
            <stringProp name="Assertion.custom_message">Expected 2xx for {ep_name}</stringProp>
            <stringProp name="Assertion.test_field">Assertion.response_code</stringProp>
            <boolProp name="Assertion.assume_success">false</boolProp>
            <intProp name="Assertion.test_type">40</intProp>
          </ResponseAssertion><hashTree/>
          <DurationAssertion guiclass="DurationAssertionGui" testclass="DurationAssertion" testname="SLA - {ep_name}" enabled="true">
            <stringProp name="DurationAssertion.duration">{response_timeout}</stringProp>
          </DurationAssertion><hashTree/>'''

        samplers_xml += f'''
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
        <hashTree>{body_xml}{extractors_xml}{assertions_xml}
          <GaussianRandomTimer guiclass="GaussianRandomTimerGui" testclass="GaussianRandomTimer" testname="Think Time" enabled="true">
            <stringProp name="ConstantTimer.delay">${{THINK_TIME}}</stringProp>
            <stringProp name="RandomTimer.range">200</stringProp>
          </GaussianRandomTimer><hashTree/>
        </hashTree>'''

    return f'''<?xml version="1.0" encoding="UTF-8"?>
<jmeterTestPlan version="1.2" properties="5.0" jmeter="5.6.3">
  <hashTree>
    <TestPlan guiclass="TestPlanGui" testclass="TestPlan" testname="{plan_name}" enabled="true">
      <stringProp name="TestPlan.comments">Full Correlation Engine | Sagar Chaudhary | {ts}</stringProp>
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
    <hashTree>{csv_xml}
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
          <boolProp name="CookieManager.clearEachIteration">false</boolProp>
        </CookieManager><hashTree/>
        <CacheManager guiclass="CacheManagerGui" testclass="CacheManager" testname="HTTP Cache Manager" enabled="true">
          <boolProp name="clearEachIteration">false</boolProp>
        </CacheManager><hashTree/>
        <HeaderManager guiclass="HeaderPanel" testclass="HeaderManager" testname="HTTP Header Manager" enabled="true">
          <collectionProp name="HeaderManager.headers">{header_xml}
          </collectionProp>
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

def parse_swagger(text):
    try:
        spec = json.loads(text)
        endpoints = []
        for path, methods in spec.get("paths", {}).items():
            for method, details in methods.items():
                if method.lower() in ["get","post","put","delete","patch"]:
                    body = ""
                    if method.lower() in ["post","put","patch"]:
                        props = details.get("requestBody",{}).get("content",{}).get("application/json",{}).get("schema",{}).get("properties",{})
                        body = json.dumps({k: f"${{{k}}}" for k in list(props.keys())[:8]}, indent=2)
                    endpoints.append({"name": details.get("summary", f"{method.upper()} {path}")[:60], "path": path, "method": method.upper(), "body": body, "response_sample": "", "content_type": "application/json"})
        return endpoints
    except:
        return []

# ── Sidebar ───────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🔧 JMeter AI Generator")
    st.markdown("*by Sagar Chaudhary*")
    st.markdown("---")
    st.markdown("### ✅ Correlation Engine v2.0")
    st.markdown("""
<span class='corr-badge badge-json'>JSON Extractor</span>
<span class='corr-badge badge-regex'>RegEx Extractor</span>
<span class='corr-badge badge-xpath'>XPath Extractor</span>
<span class='corr-badge badge-csrf'>CSRF Token</span>
<span class='corr-badge badge-chain'>Value Chaining</span>
    """, unsafe_allow_html=True)
    st.markdown("---")
    st.markdown("### ℹ️ How to use")
    st.markdown("1. Configure target + load\n2. Add endpoints\n3. Paste response samples\n4. Click Analyse\n5. Generate JMX")
    st.markdown("---")
    st.markdown("[Portfolio](https://sagar-portfolio-new.vercel.app) | [LinkedIn](https://linkedin.com/in/sagar-chaudhary-024254130)")

# ── Main ──────────────────────────────────────────────────────
st.markdown("# 🔧 JMeter AI Script Generator")
st.markdown("**Full Correlation Engine v2.0** — JSON · RegEx · XPath · CSRF · Session Tokens · Dynamic Value Chaining")
st.markdown("---")

tab1, tab2, tab3, tab4 = st.tabs(["⚙️ Configuration", "📋 Endpoints + Responses", "🔗 Correlation Map", "📄 Swagger Import"])

with tab1:
    st.markdown('<p class="section-header">🌐 Target Application</p>', unsafe_allow_html=True)
    c1,c2,c3 = st.columns(3)
    with c1:
        plan_name = st.text_input("Test Plan Name", value="API Performance Test")
        base_url  = st.text_input("Base URL (no https://)", value="api.example.com")
    with c2:
        protocol = st.selectbox("Protocol", ["https","http"])
        port     = st.number_input("Port", value=443, min_value=1, max_value=65535)
    with c3:
        auth_type  = st.selectbox("Auth Type", ["None","Bearer Token","API Key","Basic Auth"])
        auth_token = st.text_input("Token / API Key", type="password")

    st.markdown('<p class="section-header">⚡ Load Configuration</p>', unsafe_allow_html=True)
    c4,c5,c6 = st.columns(3)
    with c4:
        threads  = st.number_input("Virtual Users", min_value=1, max_value=10000, value=50)
        ramp_up  = st.number_input("Ramp-up (s)", min_value=1, value=60)
    with c5:
        duration   = st.number_input("Duration (s)", min_value=10, value=300)
        think_time = st.number_input("Think Time (ms)", min_value=0, value=1000)
    with c6:
        connect_timeout  = st.number_input("Connect Timeout (ms)", value=10000, step=1000)
        response_timeout = st.number_input("Response Timeout (ms)", value=30000, step=1000)

    st.markdown('<p class="section-header">🔧 Options</p>', unsafe_allow_html=True)
    co1,co2 = st.columns(2)
    with co1:
        enable_assertions = st.checkbox("Response Assertions", value=True)
        enable_csv        = st.checkbox("CSV Data Set", value=False)
    with co2:
        csv_file = "testdata.csv"; csv_vars = "username,password"
        if enable_csv:
            csv_file = st.text_input("CSV File", value="testdata.csv")
            csv_vars = st.text_input("CSV Variables", value="username,password,userId")

    headers_input = st.text_area("Custom Headers (Key: Value per line)", placeholder="X-Tenant-Id: tenant123", height=80)

with tab2:
    st.markdown('<p class="section-header">📋 Endpoints + Response Samples</p>', unsafe_allow_html=True)
    st.info("💡 Paste actual response JSON — the engine auto-detects tokens, IDs, CSRF, session values and wires correlations!")

    if "endpoints" not in st.session_state:
        st.session_state.endpoints = [
            {"name":"Login","path":"/api/auth/login","method":"POST",
             "body":'{"username":"${username}","password":"${password}"}',
             "response_sample":'{"data":{"token":"eyJhbGc...","userId":"usr_123","sessionId":"sess_abc","csrfToken":"tok_xyz"}}',
             "content_type":"application/json"},
            {"name":"Get User Profile","path":"/api/users/${userId}","method":"GET",
             "body":"","response_sample":'{"data":{"id":"usr_123","name":"John","accountId":"acc_456"}}',
             "content_type":"application/json"},
            {"name":"Create Order","path":"/api/orders","method":"POST",
             "body":'{"accountId":"${account_id}","item":"product_1","token":"${auth_token}"}',
             "response_sample":'{"data":{"orderId":"ord_789","status":"created","correlationId":"corr_abc"}}',
             "content_type":"application/json"},
        ]

    for i, ep in enumerate(st.session_state.endpoints):
        with st.expander(f"🔹 {ep['name']} — {ep['method']} {ep['path']}", expanded=(i==0)):
            ca,cb,cc = st.columns([3,1,2])
            with ca:
                st.session_state.endpoints[i]["name"]   = st.text_input("Name",   value=ep["name"],   key=f"n_{i}")
                st.session_state.endpoints[i]["path"]   = st.text_input("Path",   value=ep["path"],   key=f"p_{i}")
            with cb:
                st.session_state.endpoints[i]["method"] = st.selectbox("Method", ["GET","POST","PUT","DELETE","PATCH"], index=["GET","POST","PUT","DELETE","PATCH"].index(ep["method"]), key=f"m_{i}")
                st.session_state.endpoints[i]["content_type"] = st.selectbox("Content", ["application/json","text/html","application/xml"], key=f"ct_{i}")
            with cc:
                if ep["method"] in ["POST","PUT","PATCH"]:
                    st.session_state.endpoints[i]["body"] = st.text_area("Request Body", value=ep["body"], key=f"b_{i}", height=100)
            st.session_state.endpoints[i]["response_sample"] = st.text_area(
                "📥 Paste Response JSON Sample (auto-correlation source)",
                value=ep.get("response_sample",""), key=f"r_{i}", height=80,
                help="Paste real response — tokens/IDs/CSRF will be auto-extracted")

    cb1,cb2 = st.columns(2)
    with cb1:
        if st.button("➕ Add Endpoint"):
            st.session_state.endpoints.append({"name":f"Request {len(st.session_state.endpoints)+1}","path":"/api/endpoint","method":"GET","body":"","response_sample":"","content_type":"application/json"})
            st.rerun()
    with cb2:
        if st.button("🗑️ Remove Last") and len(st.session_state.endpoints) > 1:
            st.session_state.endpoints.pop()
            st.rerun()

with tab3:
    st.markdown('<p class="section-header">🔗 Auto-Detected Correlation Map</p>', unsafe_allow_html=True)
    if st.button("🔍 Analyse Correlations Now", type="primary"):
        st.session_state.correlations = detect_correlations(st.session_state.get("endpoints",[]))

    correlations = st.session_state.get("correlations", [])
    if correlations:
        st.success(f"✅ {len(correlations)} correlations auto-detected and will be wired into JMX!")
        scope_icon = {"AUTH":"🟡","SESSION":"🟠","CSRF":"🔴","CHAIN":"🟢"}
        for c in correlations:
            icon = scope_icon.get(c["scope"],"🔵")
            with st.expander(f"{icon} `${{{c['variable_name']}}}` — from **{c['source_request']}** [{c['scope']}]", expanded=False):
                col1,col2 = st.columns(2)
                with col1:
                    st.markdown(f"**Extractor Type:** `{c['extractor_type']}`")
                    st.markdown(f"**JSON Path:** `{c['json_path']}`")
                    st.markdown(f"**Scope:** `{c['scope']}`")
                with col2:
                    st.markdown(f"**RegEx:** `{c['regex_pattern'][:70]}`")
                    st.markdown(f"**XPath:** `{c['xpath_pattern'][:70]}`")
                    if c["chain_targets"]:
                        st.markdown(f"**Chains to:** {', '.join(c['chain_targets'])}")
    else:
        st.info("Click **Analyse Correlations** to auto-detect from response samples.")
        st.markdown("""
**Auto-detects:**
- 🔴 **CSRF** — `csrf`, `csrfToken`, `_csrf`, `X-CSRF-Token`, `csrfmiddlewaretoken`
- 🟠 **Session** — `sessionId`, `JSESSIONID`, `session_id`, `PHPSESSID`
- 🟡 **Auth tokens** — `token`, `accessToken`, `jwt`, `idToken`, `refresh_token`
- 🟢 **Dynamic IDs** — `userId`, `orderId`, `accountId`, `correlationId`, `clientId`
- 🟢 **Path variables** — `${userId}`, `{orderId}` in endpoint paths
- 🔗 **Value chaining** — auto-wires extracted values into downstream request bodies
        """)

with tab4:
    st.markdown('<p class="section-header">📄 Swagger/OpenAPI Import</p>', unsafe_allow_html=True)
    swagger_text = st.text_area("Paste OpenAPI JSON", height=250)
    if st.button("🔍 Parse & Import"):
        eps = parse_swagger(swagger_text)
        if eps:
            st.session_state.endpoints = eps
            st.success(f"✅ Imported {len(eps)} endpoints!")
        else:
            st.error("❌ Could not parse. Check format.")

# ── Generate ──────────────────────────────────────────────────
st.markdown("---")
st.markdown('<p class="section-header">🚀 Generate JMX with Full Correlation Engine</p>', unsafe_allow_html=True)

cg1,cg2,cg3 = st.columns(3)
with cg1: generate_clicked = st.button("⚡ Generate JMX", type="primary", use_container_width=True)
with cg2: analyse_btn     = st.button("🔍 Analyse First",  use_container_width=True)
with cg3: st.markdown(f"**Endpoints:** {len(st.session_state.get('endpoints',[]))} | **Correlations:** {len(st.session_state.get('correlations',[]))}")

if analyse_btn:
    st.session_state.correlations = detect_correlations(st.session_state.get("endpoints",[]))
    st.success(f"✅ Found {len(st.session_state.correlations)} correlations! Now click Generate JMX.")

if generate_clicked:
    parsed_headers = {}
    for line in headers_input.strip().split("\n"):
        if ":" in line:
            k,v = line.split(":",1)
            parsed_headers[k.strip()] = v.strip()

    correlations = st.session_state.get("correlations") or detect_correlations(st.session_state.get("endpoints",[]))
    st.session_state.correlations = correlations

    config = {
        "plan_name":plan_name, "base_url":base_url, "port":port, "protocol":protocol,
        "threads":threads, "ramp_up":ramp_up, "duration":duration, "think_time":think_time,
        "endpoints":st.session_state.get("endpoints",[]), "headers":parsed_headers,
        "auth_type":auth_type, "auth_token":auth_token,
        "enable_assertions":enable_assertions, "enable_csv":enable_csv,
        "csv_file":csv_file if enable_csv else "",
        "csv_vars":csv_vars if enable_csv else "",
        "response_timeout":response_timeout, "connect_timeout":connect_timeout,
    }

    with st.spinner("⚡ Generating JMX with full correlation engine..."):
        jmx_content = generate_jmx(config, correlations)

    st.success(f"✅ JMX generated! {len(config['endpoints'])} endpoints · {len(correlations)} correlations wired · {len(jmx_content.split(chr(10)))} lines")

    fname = f"{plan_name.replace(' ','_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.jmx"
    st.download_button("📥 Download JMX File", data=jmx_content, file_name=fname, mime="application/xml", use_container_width=True)

    if correlations:
        st.markdown('<p class="section-header">🔗 Correlation Summary</p>', unsafe_allow_html=True)
        icons = {"JSON":"📊","REGEX":"🔍","CSV":"📄","XPATH":"🌐"}
        for c in correlations:
            chain = f" → {', '.join(c['chain_targets'][:2])}" if c["chain_targets"] else ""
            st.markdown(f"{icons.get(c['extractor_type'],'🔵')} **`${{{c['variable_name']}}}`** — `{c['extractor_type']}` on **{c['source_request']}**{chain}")

    with st.expander("🔍 Preview JMX (first 80 lines)"):
        st.code("\n".join(jmx_content.split("\n")[:80]), language="xml")

    cs1,cs2,cs3,cs4 = st.columns(4)
    with cs1: st.metric("Endpoints", len(config["endpoints"]))
    with cs2: st.metric("Correlations", len(correlations))
    with cs3: st.metric("Virtual Users", threads)
    with cs4: st.metric("JMX Lines", len(jmx_content.split("\n")))

st.markdown("---")
st.caption("Built by **Sagar Chaudhary** | Performance Engineering Lead @ PwC India | [Portfolio](https://sagar-portfolio-new.vercel.app) | [LinkedIn](https://linkedin.com/in/sagar-chaudhary-024254130)")
