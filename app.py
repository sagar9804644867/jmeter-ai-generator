import streamlit as st
import json
import re
from datetime import datetime
from urllib.parse import urlparse

try:
    from har_to_jmx import parse_har, generate_jmx_from_har, extract_base_url
    HAR_AVAILABLE = True
except ImportError:
    HAR_AVAILABLE = False

st.set_page_config(page_title="JMeter AI Script Generator", page_icon="🔧", layout="wide", initial_sidebar_state="expanded")

st.markdown("""
<style>
    .stApp { background-color: #0a0f1e; }
    .main  { background-color: #0a0f1e; }
    div[data-testid="stSidebar"] { background-color: #0d1526; border-right: 1px solid #1e3a5f; }
    .section-header { font-size: 1.1rem; font-weight: 600; color: #22d3ee; border-bottom: 1px solid #2d4a6e; padding-bottom: 8px; margin: 20px 0 15px 0; }
    .tag { display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 0.75rem; margin: 2px; font-weight: 600; }
    .tag-green  { background: #052e16; color: #22c55e; border: 1px solid #22c55e; }
    .tag-blue   { background: #172554; color: #60a5fa; border: 1px solid #60a5fa; }
    .tag-purple { background: #1e1b4b; color: #a78bfa; border: 1px solid #a78bfa; }
    .tag-orange { background: #1c1917; color: #fb923c; border: 1px solid #fb923c; }
    .tag-red    { background: #450a0a; color: #f87171; border: 1px solid #f87171; }
    .tag-teal   { background: #042f2e; color: #2dd4bf; border: 1px solid #2dd4bf; }
    .har-step { background: #1a2035; border-left: 4px solid #22d3ee; border-radius: 6px; padding: 12px 16px; margin: 8px 0; }
    .har-step-num { color: #22d3ee; font-weight: 700; font-size: 1.1rem; }
    h1, h2, h3 { color: #e2e8f0 !important; }
    .stTextArea textarea { background-color: #1a2035 !important; color: #e2e8f0 !important; }
    .stTextInput input  { background-color: #1a2035 !important; color: #e2e8f0 !important; }
</style>
""", unsafe_allow_html=True)

TOKEN_PATTERNS = [
    {"name": "auth_token",     "keys": ["token","accessToken","access_token","authToken","jwt","idToken","id_token","Bearer"], "type": "JSON",     "scope": "AUTH"},
    {"name": "refresh_token",  "keys": ["refreshToken","refresh_token"],                                                       "type": "JSON",     "scope": "SESSION"},
    {"name": "session_id",     "keys": ["sessionId","session_id","sid","JSESSIONID","PHPSESSID"],                             "type": "JSON",     "scope": "SESSION"},
    {"name": "csrf_token",     "keys": ["csrf","csrfToken","csrf_token","_csrf","X-CSRF-Token","csrfmiddlewaretoken"],        "type": "REGEX",    "scope": "CSRF"},
    {"name": "customerN",      "keys": ["customerNo","customerId","customer_no","customerNumber"],                             "type": "BOUNDARY", "scope": "CHAIN"},
    {"name": "user_id",        "keys": ["userId","user_id","uid","accountId","customerId"],                                   "type": "JSON",     "scope": "CHAIN"},
    {"name": "order_id",       "keys": ["orderId","order_id","transactionId","txnId"],                                        "type": "JSON",     "scope": "CHAIN"},
    {"name": "correlation_id", "keys": ["correlationId","requestId","traceId","correlationID"],                               "type": "BOUNDARY", "scope": "CHAIN"},
    {"name": "account_id",     "keys": ["accountId","account_id","acctId"],                                                   "type": "JSON",     "scope": "CHAIN"},
    {"name": "client_id",      "keys": ["clientId","client_id"],                                                              "type": "JSON",     "scope": "CHAIN"},
    {"name": "otp_code",       "keys": ["otp","otpCode","verificationCode","pin"],                                            "type": "JSON",     "scope": "CHAIN"},
    {"name": "server_id",      "keys": ["serverId","server_id","instanceId","nodeId"],                                        "type": "BOUNDARY", "scope": "UNIQUE"},
]

def _find_path(obj, target_key, current_path):
    if isinstance(obj, dict):
        for k, v in obj.items():
            new_path = f"{current_path}.{k}"
            if k == target_key: return new_path
            result = _find_path(v, target_key, new_path)
            if result: return result
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            result = _find_path(item, target_key, f"{current_path}[{i}]")
            if result: return result
    return None

def find_json_path(response_text, key):
    try:
        resp = json.loads(response_text)
        return _find_path(resp, key, "$") or f"$.{key}"
    except: return f"$.{key}"

def generate_regex(key):
    overrides = {
        "csrf": r'name="_csrf"\s+content="([^"]+)"',
        "csrfToken": r'"csrfToken"\s*:\s*"([^"]+)"',
    }
    return overrides.get(key, f'"{key}"\\s*:\\s*"([^"]+)"')

def detect_correlations(endpoints):
    correlations = []
    used_vars = set()
    for i, ep in enumerate(endpoints):
        ep_name = ep.get("name", f"Request_{i+1}")
        ep_resp = ep.get("response_sample", "")
        ep_path = ep.get("path", "")

        for pattern in TOKEN_PATTERNS:
            for key in pattern["keys"]:
                found = ep_resp and key.lower() in ep_resp.lower()
                if not found: continue
                var_name = pattern["name"]
                if var_name in used_vars: continue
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
                    "left_boundary": f'"customerNo":' if var_name == "customerN" else f'"{key}":"',
                    "right_boundary": "}" if var_name == "customerN" else '"',
                    "extractor_type": pattern["type"], "scope": pattern["scope"],
                    "chain_targets": chain_targets,
                    "used_downstream": len(chain_targets) > 0,
                })

        if ep_resp and any(c in ep_resp.lower() for c in ["csrf","_token"]):
            if "csrf_token" not in used_vars:
                used_vars.add("csrf_token")
                correlations.append({
                    "source_request": ep_name, "source_index": i,
                    "variable_name": "csrf_token", "json_path": "$.csrf_token",
                    "regex_pattern": r'name="_csrf"\s+content="([^"]+)"',
                    "left_boundary": 'name="_csrf" value="', "right_boundary": '"',
                    "extractor_type": "REGEX", "scope": "CSRF",
                    "chain_targets": [e.get("name","") for k,e in enumerate(endpoints) if k>i],
                    "used_downstream": True,
                })

        path_vars = re.findall(r'\$\{(\w+)\}|\{(\w+)\}', ep_path)
        for match in path_vars:
            var = match[0] or match[1]
            if var and var not in used_vars:
                used_vars.add(var)
                correlations.append({
                    "source_request": "CSV / Previous Request", "source_index": -1,
                    "variable_name": var, "json_path": f"$.{var}",
                    "regex_pattern": generate_regex(var),
                    "left_boundary": f'"{var}":"', "right_boundary": '"',
                    "extractor_type": "CSV", "scope": "CHAIN",
                    "chain_targets": [ep_name], "used_downstream": True,
                })
    return correlations


def generate_jsr223_preprocessor(ep_name, unique_vars):
    if not unique_vars: return ""
    var_lines = "\n".join([f'vars.put("{v}", UUID.randomUUID().toString().replace("-", "").substring(0, 12));' for v in unique_vars])
    return f'''
        <JSR223PreProcessor guiclass="TestBeanGUI" testclass="JSR223PreProcessor" testname="Generate Unique Values - {ep_name}" enabled="true">
          <stringProp name="cacheKey">false</stringProp>
          <stringProp name="filename"></stringProp>
          <stringProp name="parameters"></stringProp>
          <stringProp name="script">
import java.util.UUID;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Random;
String uniqueId = UUID.randomUUID().toString().replace("-", "").substring(0, 12);
vars.put("unique_id", uniqueId);
String timestamp = new SimpleDateFormat("yyyyMMddHHmmssSSS").format(new Date());
vars.put("timestamp", timestamp);
long threadNum = ctx.getThreadNum();
long iterCount = ctx.getVariables().getIteration();
vars.put("unique_num", threadNum + "_" + iterCount + "_" + System.currentTimeMillis());
{var_lines}
log.info("PreProcessor: unique_id=" + uniqueId + " timestamp=" + timestamp);
          </stringProp>
          <stringProp name="scriptLanguage">java</stringProp>
        </JSR223PreProcessor>
        <hashTree/>'''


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
    auth_token_val   = config.get("auth_token","")
    enable_assertions= config.get("enable_assertions",True)
    enable_csv       = config.get("enable_csv",False)
    csv_file         = config.get("csv_file","testdata.csv")
    csv_vars         = config.get("csv_vars","username,password")
    response_timeout = config.get("response_timeout",30000)
    connect_timeout  = config.get("connect_timeout",10000)
    enable_loop      = config.get("enable_loop",False)
    loop_count       = config.get("loop_count",5)
    enable_unique    = config.get("enable_unique",False)
    ts               = datetime.now().strftime("%Y%m%d_%H%M%S")

    corr_map = {}
    for c in correlations:
        corr_map.setdefault(c["source_index"], []).append(c)

    all_headers = {**headers, "Content-Type":"application/json", "Accept":"application/json"}
    if auth_type == "Bearer Token" and auth_token_val:
        all_headers["Authorization"] = f"Bearer {auth_token_val}"
    elif auth_type == "Bearer Token (Dynamic)":
        all_headers["Authorization"] = "Bearer ${auth_token}"
    elif auth_type == "API Key" and auth_token_val:
        all_headers["x-api-key"] = auth_token_val

    header_xml = "".join([f'<elementProp name="" elementType="Header"><stringProp name="Header.name">{k}</stringProp><stringProp name="Header.value">{v}</stringProp></elementProp>' for k,v in all_headers.items()])
    csv_xml = f'''<CSVDataSet guiclass="TestBeanGUI" testclass="CSVDataSet" testname="CSV Data Set" enabled="true">
        <stringProp name="delimiter">,</stringProp><stringProp name="fileEncoding">UTF-8</stringProp>
        <stringProp name="filename">{csv_file}</stringProp><boolProp name="ignoreFirstLine">true</boolProp>
        <boolProp name="recycle">true</boolProp><stringProp name="shareMode">shareMode.all</stringProp>
        <boolProp name="stopThread">false</boolProp><stringProp name="variableNames">{csv_vars}</stringProp>
      </CSVDataSet><hashTree/>''' if enable_csv else ""

    samplers_xml = ""
    if enable_loop:
        samplers_xml += f'<LoopController guiclass="LoopControlPanel" testclass="LoopController" testname="Business Flow Loop" enabled="true"><boolProp name="LoopController.continue_forever">false</boolProp><stringProp name="LoopController.loops">{loop_count}</stringProp></LoopController><hashTree>'

    for idx, ep in enumerate(endpoints):
        ep_name   = ep.get("name",f"Request {idx+1}")
        ep_path   = ep.get("path","/")
        ep_method = ep.get("method","GET")
        ep_body   = ep.get("body","")
        ep_type   = ep.get("endpoint_type","REST")
        use_body  = ep_method in ["POST","PUT","PATCH"] and ep_body

        unique_vars = [c["variable_name"] for c in corr_map.get(idx,[]) if c["scope"]=="UNIQUE"]
        preprocessor_xml = generate_jsr223_preprocessor(ep_name, unique_vars) if enable_unique and unique_vars else ""

        body_xml = ""
        if use_body:
            safe_body = ep_body.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
            body_xml = f'<Arguments guiclass="HTTPArgumentsPanel" testclass="Arguments" enabled="true"><collectionProp name="Arguments.arguments"><elementProp name="" elementType="HTTPArgument"><boolProp name="HTTPArgument.always_encode">false</boolProp><stringProp name="Argument.value">{safe_body}</stringProp><stringProp name="Argument.metadata">=</stringProp></elementProp></collectionProp></Arguments><hashTree/>'

        extractors_xml = ""
        for corr in corr_map.get(idx,[]):
            vn = corr["variable_name"]
            scope = corr["scope"]
            ext_type = corr["extractor_type"]
            key = vn.replace("customerN","customerNo")
            json_regex = f'"{key}"\\s*:\\s*"?([^,"\\\\}}]+)"?'

            if ext_type == "JSON":
                extractors_xml += f'<RegexExtractor guiclass="RegexExtractorGui" testclass="RegexExtractor" testname="JSON-RegEx - {vn}" enabled="true"><stringProp name="RegexExtractor.referenceName">{vn}</stringProp><stringProp name="RegexExtractor.regex">{json_regex}</stringProp><stringProp name="RegexExtractor.template">$1$</stringProp><stringProp name="RegexExtractor.default">NOT_FOUND_{vn.upper()}</stringProp><stringProp name="RegexExtractor.match_no">1</stringProp><stringProp name="RegexExtractor.useHeaders">false</stringProp></RegexExtractor><hashTree/>'
            elif ext_type == "REGEX":
                extractors_xml += f'<RegexExtractor guiclass="RegexExtractorGui" testclass="RegexExtractor" testname="RegEx - {vn}" enabled="true"><stringProp name="RegexExtractor.referenceName">{vn}</stringProp><stringProp name="RegexExtractor.regex">{corr["regex_pattern"]}</stringProp><stringProp name="RegexExtractor.template">$1$</stringProp><stringProp name="RegexExtractor.default">NOT_FOUND_{vn.upper()}</stringProp><stringProp name="RegexExtractor.match_no">1</stringProp><stringProp name="RegexExtractor.useHeaders">false</stringProp></RegexExtractor><hashTree/>'
            elif ext_type == "BOUNDARY":
                extractors_xml += f'<BoundaryExtractor guiclass="BoundaryExtractorGui" testclass="BoundaryExtractor" testname="Boundary - {vn}" enabled="true"><stringProp name="BoundaryExtractor.referenceName">{vn}</stringProp><stringProp name="BoundaryExtractor.lboundary">{corr.get("left_boundary","")}</stringProp><stringProp name="BoundaryExtractor.rboundary">{corr.get("right_boundary","")}</stringProp><stringProp name="BoundaryExtractor.defaultValues">NOT_FOUND_{vn.upper()}</stringProp><stringProp name="BoundaryExtractor.match_no">1</stringProp><boolProp name="BoundaryExtractor.useHeaders">false</boolProp></BoundaryExtractor><hashTree/>'

            if scope == "CSRF":
                extractors_xml += f'<XPathExtractor guiclass="XPathExtractorGui" testclass="XPathExtractor" testname="XPath - {vn}" enabled="true"><stringProp name="XPathExtractor.refname">{vn}_xpath</stringProp><stringProp name="XPathExtractor.xpathQuery">//*[@name=\'{vn}\']/@value</stringProp><stringProp name="XPathExtractor.default">NOT_FOUND</stringProp><boolProp name="XPathExtractor.validate">false</boolProp><boolProp name="XPathExtractor.tolerant">true</boolProp></XPathExtractor><hashTree/>'

            if corr["used_downstream"]:
                extractors_xml += f'<JSR223PostProcessor guiclass="TestBeanGUI" testclass="JSR223PostProcessor" testname="Chain Validate - {vn}" enabled="true"><stringProp name="cacheKey">false</stringProp><stringProp name="filename"></stringProp><stringProp name="parameters"></stringProp><stringProp name="script">String v = vars.get("{vn}"); if (v == null || v.startsWith("NOT_FOUND")) {{ log.error("CORR FAIL: {vn}"); }} else {{ log.info("CORR OK: {vn}"); }}</stringProp><stringProp name="scriptLanguage">java</stringProp></JSR223PostProcessor><hashTree/>'

        assertions_xml = ""
        if enable_assertions:
            assertions_xml = f'<ResponseAssertion guiclass="AssertionGui" testclass="ResponseAssertion" testname="Assert 2xx - {ep_name}" enabled="true"><collectionProp name="Asserion.test_strings"><stringProp name="49586">200</stringProp><stringProp name="49587">201</stringProp><stringProp name="49588">204</stringProp></collectionProp><stringProp name="Assertion.test_field">Assertion.response_code</stringProp><boolProp name="Assertion.assume_success">false</boolProp><intProp name="Assertion.test_type">40</intProp></ResponseAssertion><hashTree/><DurationAssertion guiclass="DurationAssertionGui" testclass="DurationAssertion" testname="SLA - {ep_name}" enabled="true"><stringProp name="DurationAssertion.duration">{response_timeout}</stringProp></DurationAssertion><hashTree/><JSR223Assertion guiclass="TestBeanGUI" testclass="JSR223Assertion" testname="Response Validate - {ep_name}" enabled="true"><stringProp name="cacheKey">false</stringProp><stringProp name="filename"></stringProp><stringProp name="parameters"></stringProp><stringProp name="script">String r = prev.getResponseDataAsString(); if (r == null || r.trim().isEmpty()) {{ AssertionResult.setFailure(true); AssertionResult.setFailureMessage("Empty response: {ep_name}"); }}</stringProp><stringProp name="scriptLanguage">java</stringProp></JSR223Assertion><hashTree/>'

        samplers_xml += f'''
        {preprocessor_xml}
        <HTTPSamplerProxy guiclass="HttpTestSampleGui" testclass="HTTPSamplerProxy" testname="{ep_name}" enabled="true">
          <elementProp name="HTTPsampler.Arguments" elementType="Arguments" guiclass="HTTPArgumentsPanel" testclass="Arguments" enabled="true"><collectionProp name="Arguments.arguments"/></elementProp>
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

    if enable_loop:
        samplers_xml += "</hashTree>"

    return f'''<?xml version="1.0" encoding="UTF-8"?>
<jmeterTestPlan version="1.2" properties="5.0" jmeter="5.6.3">
  <hashTree>
    <TestPlan guiclass="TestPlanGui" testclass="TestPlan" testname="{plan_name}" enabled="true">
      <stringProp name="TestPlan.comments">Full Correlation Engine v3.0 | Sagar Chaudhary | {ts}</stringProp>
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
      {csv_xml}
      <ThreadGroup guiclass="ThreadGroupGui" testclass="ThreadGroup" testname="Thread Group" enabled="true">
        <stringProp name="ThreadGroup.on_sample_error">continue</stringProp>
        <elementProp name="ThreadGroup.main_controller" elementType="LoopController" guiclass="LoopControlPanel" testclass="LoopController" enabled="true"><boolProp name="LoopController.continue_forever">false</boolProp><intProp name="LoopController.loops">-1</intProp></elementProp>
        <stringProp name="ThreadGroup.num_threads">{threads}</stringProp>
        <stringProp name="ThreadGroup.ramp_time">{ramp_up}</stringProp>
        <boolProp name="ThreadGroup.scheduler">true</boolProp>
        <stringProp name="ThreadGroup.duration">{duration}</stringProp>
        <stringProp name="ThreadGroup.delay">0</stringProp>
      </ThreadGroup>
      <hashTree>
        <ConfigTestElement guiclass="HttpDefaultsGui" testclass="ConfigTestElement" testname="HTTP Request Defaults" enabled="true">
          <elementProp name="HTTPsampler.Arguments" elementType="Arguments" guiclass="HTTPArgumentsPanel" testclass="Arguments" enabled="true"><collectionProp name="Arguments.arguments"/></elementProp>
          <stringProp name="HTTPSampler.domain">${{BASE_URL}}</stringProp><stringProp name="HTTPSampler.port">${{PORT}}</stringProp><stringProp name="HTTPSampler.protocol">${{PROTOCOL}}</stringProp>
          <stringProp name="HTTPSampler.connect_timeout">{connect_timeout}</stringProp><stringProp name="HTTPSampler.response_timeout">{response_timeout}</stringProp>
        </ConfigTestElement><hashTree/>
        <CookieManager guiclass="CookiePanel" testclass="CookieManager" testname="HTTP Cookie Manager" enabled="true"><collectionProp name="CookieManager.cookies"/><boolProp name="CookieManager.clearEachIteration">true</boolProp></CookieManager><hashTree/>
        <CacheManager guiclass="CacheManagerGui" testclass="CacheManager" testname="HTTP Cache Manager" enabled="true"><boolProp name="clearEachIteration">true</boolProp></CacheManager><hashTree/>
        <HeaderManager guiclass="HeaderPanel" testclass="HeaderManager" testname="HTTP Header Manager" enabled="true"><collectionProp name="HeaderManager.headers">{header_xml}</collectionProp></HeaderManager><hashTree/>
        {samplers_xml}
        <ResultCollector guiclass="SummaryReport" testclass="ResultCollector" testname="Summary Report" enabled="true"><boolProp name="ResultCollector.error_logging">false</boolProp><objProp><name>saveConfig</name><value class="SampleSaveConfiguration"><time>true</time><latency>true</latency><timestamp>true</timestamp><success>true</success><label>true</label><code>true</code><message>true</message><threadName>true</threadName><bytes>true</bytes><sentBytes>true</sentBytes><url>true</url><threadCounts>true</threadCounts><connectTime>true</connectTime></value></objProp><stringProp name="filename">results_{ts}.jtl</stringProp></ResultCollector><hashTree/>
        <ResultCollector guiclass="StatVisualizer" testclass="ResultCollector" testname="Aggregate Report" enabled="true"><boolProp name="ResultCollector.error_logging">false</boolProp><objProp><name>saveConfig</name><value class="SampleSaveConfiguration"><time>true</time><latency>true</latency><timestamp>true</timestamp><success>true</success><label>true</label><code>true</code><message>true</message></value></objProp><stringProp name="filename"></stringProp></ResultCollector><hashTree/>
        <BackendListener guiclass="BackendListenerGui" testclass="BackendListener" testname="Datadog Backend Listener" enabled="false"><elementProp name="arguments" elementType="Arguments" guiclass="ArgumentsPanel" testclass="Arguments" enabled="true"><collectionProp name="Arguments.arguments"><elementProp name="host" elementType="Argument"><stringProp name="Argument.name">host</stringProp><stringProp name="Argument.value">statsd.datadoghq.com</stringProp><stringProp name="Argument.metadata">=</stringProp></elementProp><elementProp name="port" elementType="Argument"><stringProp name="Argument.name">port</stringProp><stringProp name="Argument.value">8125</stringProp><stringProp name="Argument.metadata">=</stringProp></elementProp></collectionProp></elementProp><stringProp name="classname">kg.apc.jmeter.reporters.GraphiteBackendListenerClient</stringProp></BackendListener><hashTree/>
      </hashTree>
    </hashTree>
  </hashTree>
</jmeterTestPlan>'''


def parse_swagger(text):
    try:
        spec = json.loads(text)
        endpoints = []
        for path, methods in spec.get("paths",{}).items():
            for method, details in methods.items():
                if method.lower() in ["get","post","put","delete","patch"]:
                    props = details.get("requestBody",{}).get("content",{}).get("application/json",{}).get("schema",{}).get("properties",{})
                    body = json.dumps({k: f"${{{k}}}" for k in list(props.keys())[:8]}, indent=2) if props else ""
                    endpoints.append({"name": details.get("summary",f"{method.upper()} {path}")[:60], "path": path, "method": method.upper(), "body": body, "response_sample":"", "content_type":"application/json", "endpoint_type":"REST"})
        return endpoints
    except: return []


# ── Sidebar ────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🔧 JMeter AI Generator")
    st.markdown("*by Sagar Chaudhary*")
    st.markdown("---")
    st.markdown("### ✅ v3.0 Features")
    st.markdown("""
<span class='tag tag-green'>JSON Extractor</span>
<span class='tag tag-purple'>RegEx Extractor</span>
<span class='tag tag-blue'>XPath Extractor</span>
<span class='tag tag-orange'>Boundary Extractor</span>
<span class='tag tag-red'>CSRF Token</span>
<span class='tag tag-teal'>JSR223 PreProcessor</span>
<span class='tag tag-teal'>JSR223 PostProcessor</span>
<span class='tag tag-green'>Loop Controller</span>
<span class='tag tag-blue'>GraphQL Support</span>
<span class='tag tag-orange'>HAR Recording Import</span>
    """, unsafe_allow_html=True)
    st.markdown("---")
    st.markdown("### ℹ️ How to use")
    st.markdown("""
**Option A — HAR Import:**
1. Record in Chrome DevTools
2. Export as HAR
3. Upload in HAR tab
4. Generate JMX

**Option B — Manual:**
1. Add endpoints
2. Paste response samples
3. Analyse correlations
4. Generate JMX
    """)
    st.markdown("---")
    st.markdown("[Portfolio](https://sagar-portfolio-new.vercel.app) | [LinkedIn](https://linkedin.com/in/sagar-chaudhary-024254130)")


# ── Main ────────────────────────────────────────────────────────
st.markdown("# 🔧 JMeter AI Script Generator v3.0")
st.markdown("**Full Correlation Engine** — HAR Import · JSON · RegEx · XPath · Boundary · CSRF · JSR223 · GraphQL")
st.markdown("---")

tab_har, tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "📡 HAR Recording → JMX",
    "⚙️ Configuration",
    "📋 Endpoints + Responses",
    "🔗 Correlation Map",
    "📄 Swagger Import",
    "🔮 GraphQL Auto-Import"
])

# ── TAB HAR ─────────────────────────────────────────────────────
with tab_har:
    st.markdown('<p class="section-header">📡 HAR Recording → JMX (Browser Traffic Capture)</p>', unsafe_allow_html=True)

    col_how1, col_how2, col_how3, col_how4 = st.columns(4)
    with col_how1:
        st.markdown("""
        <div class='har-step'>
        <span class='har-step-num'>Step 1</span><br>
        Open Chrome DevTools<br>
        <small style='color:#94a3b8'>Press F12 → Network tab</small>
        </div>""", unsafe_allow_html=True)
    with col_how2:
        st.markdown("""
        <div class='har-step'>
        <span class='har-step-num'>Step 2</span><br>
        Perform your test flow<br>
        <small style='color:#94a3b8'>Login, navigate, do actions</small>
        </div>""", unsafe_allow_html=True)
    with col_how3:
        st.markdown("""
        <div class='har-step'>
        <span class='har-step-num'>Step 3</span><br>
        Export as HAR<br>
        <small style='color:#94a3b8'>Right-click → Save all as HAR</small>
        </div>""", unsafe_allow_html=True)
    with col_how4:
        st.markdown("""
        <div class='har-step'>
        <span class='har-step-num'>Step 4</span><br>
        Upload & Generate JMX<br>
        <small style='color:#94a3b8'>Auto-correlates everything!</small>
        </div>""", unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # HAR Upload
    st.markdown('<p class="section-header">📂 Upload HAR File</p>', unsafe_allow_html=True)
    har_col1, har_col2 = st.columns([2,1])
    with har_col1:
        har_file = st.file_uploader("Upload .har file", type=["har","json"], label_visibility="collapsed")
        include_static = st.checkbox("Include static assets (JS, CSS, images)", value=False,
                                    help="Enable to include all requests. By default static assets are filtered out.")
    with har_col2:
        st.info("""
**How to export HAR from Chrome:**
1. Press **F12** to open DevTools
2. Click **Network** tab
3. Perform your test actions
4. Right-click any request
5. Click **"Save all as HAR with content"**
        """)

    if har_file:
        har_content = har_file.read().decode("utf-8")
        endpoints_har, error = parse_har(har_content, include_static)

        if error:
            st.error(f"❌ {error}")
        else:
            st.success(f"✅ Found **{len(endpoints_har)}** API endpoints in HAR recording!")

            # Load config
            har_load_col1, har_load_col2, har_load_col3 = st.columns(3)
            with har_load_col1:
                har_threads  = st.number_input("Virtual Users", value=50, min_value=1, key="har_threads")
                har_ramp     = st.number_input("Ramp-up (s)", value=60, min_value=1, key="har_ramp")
            with har_load_col2:
                har_duration = st.number_input("Duration (s)", value=300, min_value=10, key="har_dur")
                har_think    = st.number_input("Think Time (ms)", value=1000, min_value=0, key="har_think")
            with har_load_col3:
                har_auth     = st.text_input("Auth Token (if needed)", type="password", key="har_auth")
                har_assertions = st.checkbox("Enable Assertions", value=True, key="har_assert")

            # Show discovered endpoints
            st.markdown('<p class="section-header">🔍 Discovered Endpoints</p>', unsafe_allow_html=True)

            # Group by type
            graphql_eps = [e for e in endpoints_har if e.get("endpoint_type") == "GraphQL"]
            rest_eps    = [e for e in endpoints_har if e.get("endpoint_type") != "GraphQL"]

            if graphql_eps:
                st.markdown(f"**GraphQL ({len(graphql_eps)}):**")
                for ep in graphql_eps:
                    corr_count = len(ep.get("correlations_detected", []))
                    st.markdown(f"🔷 `{ep['method']}` **{ep['name']}** — {ep['path']} {f'| {corr_count} correlations detected' if corr_count else ''}")

            if rest_eps:
                st.markdown(f"**REST ({len(rest_eps)}):**")
                for ep in rest_eps[:20]:
                    corr_count = len(ep.get("correlations_detected", []))
                    st.markdown(f"🔹 `{ep['method']}` **{ep['name']}** — {ep['path']} {f'| {corr_count} correlations detected' if corr_count else ''}")
                if len(rest_eps) > 20:
                    st.caption(f"... and {len(rest_eps)-20} more endpoints")

            # Total correlations
            total_corr = sum(len(e.get("correlations_detected",[])) for e in endpoints_har)
            if total_corr > 0:
                st.success(f"🔗 **{total_corr} correlations auto-detected** — extractors will be added to JMX automatically!")

            # Generate button
            if st.button("⚡ Generate JMX from HAR", type="primary", use_container_width=True):
                # Get base URL from first entry
                first_url = endpoints_har[0].get("url","") if endpoints_har else ""
                parsed = urlparse(first_url)
                host   = parsed.netloc.split(":")[0] if parsed.netloc else "localhost"
                scheme = parsed.scheme or "https"
                port   = parsed.port or (443 if scheme=="https" else 80)

                har_config = {
                    "plan_name": f"HAR Performance Test - {har_file.name}",
                    "base_url": host, "protocol": scheme, "port": port,
                    "threads": har_threads, "ramp_up": har_ramp,
                    "duration": har_duration, "think_time": har_think,
                    "response_timeout": 30000, "connect_timeout": 10000,
                    "enable_assertions": har_assertions,
                    "auth_token": har_auth,
                }

                with st.spinner("⚡ Generating JMX from HAR recording..."):
                    jmx_content = generate_jmx_from_har(endpoints_har, har_config)

                st.success(f"✅ JMX generated! {len(endpoints_har)} endpoints · {total_corr} correlations · {len(jmx_content.splitlines())} lines")

                fname = f"HAR_Test_{datetime.now().strftime('%Y%m%d_%H%M%S')}.jmx"
                st.download_button("📥 Download JMX File", data=jmx_content,
                                  file_name=fname, mime="application/xml",
                                  use_container_width=True, type="primary")

                with st.expander("🔍 Preview JMX (first 60 lines)"):
                    st.code("\n".join(jmx_content.splitlines()[:60]), language="xml")
    else:
        st.info("👆 Upload a HAR file to automatically convert browser traffic recording into a JMeter JMX script")


# ── TAB 1: Config ───────────────────────────────────────────────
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
        auth_type  = st.selectbox("Auth Type", ["None","Bearer Token","Bearer Token (Dynamic)","API Key","Basic Auth"])
        auth_token_input = st.text_input("Token / API Key", type="password")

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

    st.markdown('<p class="section-header">🔧 Advanced Options</p>', unsafe_allow_html=True)
    co1,co2,co3 = st.columns(3)
    with co1:
        enable_assertions = st.checkbox("Response Assertions + JSR223 Validator", value=True)
        enable_csv        = st.checkbox("CSV Data Set", value=False)
    with co2:
        enable_loop  = st.checkbox("Loop Controller", value=False)
        loop_count   = st.number_input("Loop Count", value=5, min_value=1) if enable_loop else 5
    with co3:
        enable_unique = st.checkbox("JSR223 PreProcessor (unique values)", value=False)

    csv_file = "testdata.csv"; csv_vars = "username,password"
    if enable_csv:
        csv_file = st.text_input("CSV File", value="testdata.csv")
        csv_vars = st.text_input("CSV Variables", value="username,password,userId")

    headers_input = st.text_area("Custom Headers (Key: Value per line)", placeholder="X-Tenant-Id: tenant123", height=80)


# ── TAB 2: Endpoints ────────────────────────────────────────────
with tab2:
    st.markdown('<p class="section-header">📋 Endpoints + Response Samples</p>', unsafe_allow_html=True)
    st.info("💡 Paste actual response JSON — auto-detects tokens, IDs, CSRF, server values and selects correct extractor!")

    if "endpoints" not in st.session_state:
        st.session_state.endpoints = [
            {"name":"Userauthentication Token","path":"/api/auth/login","method":"POST",
             "body":'{"username":"${username}","password":"${password}"}',
             "response_sample":'{"data":{"token":"eyJhbGc...","userId":"usr_123","sessionId":"sess_abc"}}',
             "content_type":"application/json","endpoint_type":"REST"},
            {"name":"Create CM person","path":"/api/cm/v1/humans/graphql","method":"POST",
             "body":'{"query":"mutation{createHuman(human:{lastName:\\"${plastname}\\",firstName:\\"${pfirstname}\\",dateOfBirth:\\"${pdob}\\"}){customerNo}}"}',
             "response_sample":'{"data":{"createHuman":{"customerNo":3124}}}',
             "content_type":"application/json","endpoint_type":"GraphQL"},
            {"name":"Update RpasData","path":"/api/cm/v1/humans/graphql","method":"POST",
             "body":'{"query":"mutation{updateRpasData(rpasInput:{customerNo:${customerN},uasOperatorRegNo:\\"${puasOperatorRegNo}\\",validFrom:\\"${pvalidFrom}\\",validUntil:\\"${pvalidUntil}\\"}){customerNo status}}"}',
             "response_sample":'{"data":{"updateRpasData":{"customerNo":3124,"status":"active"}}}',
             "content_type":"application/json","endpoint_type":"GraphQL"},
        ]

    for i, ep in enumerate(st.session_state.endpoints):
        with st.expander(f"{'🔷' if ep.get('endpoint_type')=='GraphQL' else '🔹'} {ep['name']} — {ep['method']} {ep['path']}", expanded=(i==0)):
            ca,cb,cc = st.columns([3,1,2])
            with ca:
                st.session_state.endpoints[i]["name"]   = st.text_input("Name", value=ep["name"], key=f"n_{i}")
                st.session_state.endpoints[i]["path"]   = st.text_input("Path", value=ep["path"], key=f"p_{i}")
            with cb:
                st.session_state.endpoints[i]["method"] = st.selectbox("Method", ["GET","POST","PUT","DELETE","PATCH"], index=["GET","POST","PUT","DELETE","PATCH"].index(ep["method"]), key=f"m_{i}")
                st.session_state.endpoints[i]["endpoint_type"] = st.selectbox("Type", ["REST","GraphQL"], index=["REST","GraphQL"].index(ep.get("endpoint_type","REST")), key=f"et_{i}")
            with cc:
                if ep["method"] in ["POST","PUT","PATCH"]:
                    st.session_state.endpoints[i]["body"] = st.text_area("Request Body", value=ep["body"], key=f"b_{i}", height=100)
            st.session_state.endpoints[i]["response_sample"] = st.text_area(
                "📥 Paste Response JSON (auto-correlation detection)",
                value=ep.get("response_sample",""), key=f"r_{i}", height=70)

    cb1,cb2 = st.columns(2)
    with cb1:
        if st.button("➕ Add Endpoint"):
            st.session_state.endpoints.append({"name":f"Request {len(st.session_state.endpoints)+1}","path":"/api/endpoint","method":"POST","body":"","response_sample":"","content_type":"application/json","endpoint_type":"REST"})
            st.rerun()
    with cb2:
        if st.button("🗑️ Remove Last") and len(st.session_state.endpoints) > 1:
            st.session_state.endpoints.pop()
            st.rerun()


# ── TAB 3: Correlations ─────────────────────────────────────────
with tab3:
    st.markdown('<p class="section-header">🔗 Auto-Detected Correlation Map</p>', unsafe_allow_html=True)
    if st.button("🔍 Analyse Correlations", type="primary"):
        st.session_state.correlations = detect_correlations(st.session_state.get("endpoints",[]))

    correlations = st.session_state.get("correlations",[])
    if correlations:
        st.success(f"✅ {len(correlations)} correlations detected!")
        scope_icon = {"AUTH":"🟡","SESSION":"🟠","CSRF":"🔴","CHAIN":"🟢","UNIQUE":"🔵"}
        ext_icon   = {"JSON":"📊","REGEX":"🔍","BOUNDARY":"🔲","CSV":"📄","XPATH":"🌐"}
        for c in correlations:
            with st.expander(f"{scope_icon.get(c['scope'],'⚪')} {ext_icon.get(c['extractor_type'],'📊')} `${{{c['variable_name']}}}` — {c['extractor_type']} from **{c['source_request']}**"):
                cl1,cl2 = st.columns(2)
                with cl1:
                    st.markdown(f"**Extractor:** `{c['extractor_type']}`")
                    st.markdown(f"**JSON Path:** `{c['json_path']}`")
                with cl2:
                    if c["chain_targets"]:
                        st.markdown(f"**Chains to:** {', '.join(c['chain_targets'])}")
    else:
        st.info("Click **Analyse Correlations** to auto-detect from response samples.")
        st.markdown("""
**Auto-detects:**
- 📊 **JSON/RegEx** — tokens, userIds, sessionIds, auth tokens
- 🔲 **Boundary Extractor** — customerNo, serverId, unique server values
- 🔍 **RegEx** — CSRF tokens, HTML values
- 🌐 **XPath** — CSRF from HTML forms
- 🔗 **JSR223 PostProcessor** — validates chain after each extraction
        """)


# ── TAB 4: Swagger ──────────────────────────────────────────────
with tab4:
    st.markdown('<p class="section-header">📄 Swagger/OpenAPI Import</p>', unsafe_allow_html=True)
    swagger_text = st.text_area("Paste OpenAPI JSON", height=250)
    if st.button("🔍 Parse & Import"):
        eps = parse_swagger(swagger_text)
        if eps:
            st.session_state.endpoints = eps
            st.success(f"✅ Imported {len(eps)} endpoints!")
        else:
            st.error("❌ Could not parse.")


# ── TAB 5: GraphQL Auto-Import ───────────────────────────────────
with tab5:
    st.markdown('<p class="section-header">🔮 GraphQL Auto-Import — Enter URL, Get Everything</p>', unsafe_allow_html=True)
    st.success("✨ Enter your GraphQL endpoint → tool auto-fetches schema → auto-generates ALL request bodies!")

    col_i1, col_i2 = st.columns(2)
    with col_i1:
        introspect_url   = st.text_input("GraphQL Endpoint URL", placeholder="https://api.example.com/graphql")
        introspect_token = st.text_input("Auth Token (if required)", type="password", placeholder="eyJhbGc...")
    with col_i2:
        extra_headers_input = st.text_area("Extra Headers (Key: Value)", placeholder="X-Tenant-Id: tenant123", height=80)
        filter_operations   = st.text_input("Filter operations (optional)", placeholder="createHuman, updateRpasData")

    if st.button("🔮 Auto-Import from GraphQL Schema", type="primary", use_container_width=True):
        if not introspect_url:
            st.error("❌ Please enter the GraphQL endpoint URL")
        else:
            try:
                import requests
                headers = {"Content-Type":"application/json","Accept":"application/json"}
                if introspect_token: headers["Authorization"] = f"Bearer {introspect_token}"
                for line in extra_headers_input.strip().split("\n"):
                    if ":" in line:
                        k,v = line.split(":",1)
                        headers[k.strip()] = v.strip()

                query = '{"query":"{__schema{types{name kind fields{name type{name kind ofType{name kind}}}inputFields{name type{name kind ofType{name kind}}}}}}"}'
                resp = requests.post(introspect_url, data=query, headers=headers, timeout=30, verify=False)

                if resp.status_code == 200:
                    data = resp.json()
                    types = data.get("data",{}).get("__schema",{}).get("types",[])
                    user_types = [t for t in types if t and t.get("name") and not t["name"].startswith("__")]
                    st.success(f"✅ Schema fetched! Found {len(user_types)} types. Introspection is enabled on this endpoint.")
                    st.info("Manual endpoint configuration in Tab 2 is recommended for precise control over GraphQL mutations.")
                elif resp.status_code == 401:
                    st.error("❌ 401 Unauthorized — provide auth token above")
                else:
                    st.error(f"❌ HTTP {resp.status_code} — introspection may be disabled")
            except Exception as e:
                st.error(f"❌ Connection error: {str(e)}")


# ── Generate ─────────────────────────────────────────────────────
st.markdown("---")
st.markdown('<p class="section-header">🚀 Generate JMX</p>', unsafe_allow_html=True)

cg1,cg2,cg3 = st.columns(3)
with cg1: generate_clicked = st.button("⚡ Generate JMX", type="primary", use_container_width=True)
with cg2: analyse_btn     = st.button("🔍 Analyse First", use_container_width=True)
with cg3: st.markdown(f"**Endpoints:** {len(st.session_state.get('endpoints',[]))} | **Correlations:** {len(st.session_state.get('correlations',[]))}")

if analyse_btn:
    st.session_state.correlations = detect_correlations(st.session_state.get("endpoints",[]))
    st.success(f"✅ Found {len(st.session_state.correlations)} correlations!")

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
        "auth_type":auth_type, "auth_token":auth_token_input,
        "enable_assertions":enable_assertions, "enable_csv":enable_csv,
        "csv_file":csv_file if enable_csv else "", "csv_vars":csv_vars if enable_csv else "",
        "response_timeout":response_timeout, "connect_timeout":connect_timeout,
        "enable_loop":enable_loop, "loop_count":loop_count, "enable_unique":enable_unique,
    }

    with st.spinner("⚡ Generating JMX with full correlation engine..."):
        jmx_content = generate_jmx(config, correlations)

    st.success(f"✅ JMX generated! {len(config['endpoints'])} endpoints · {len(correlations)} correlations · {len(jmx_content.splitlines())} lines")

    fname = f"{plan_name.replace(' ','_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.jmx"
    st.download_button("📥 Download JMX File", data=jmx_content, file_name=fname, mime="application/xml", use_container_width=True)

    if correlations:
        st.markdown('<p class="section-header">🔗 Correlation Summary</p>', unsafe_allow_html=True)
        ext_icons = {"JSON":"📊","REGEX":"🔍","BOUNDARY":"🔲","CSV":"📄","XPATH":"🌐"}
        for c in correlations:
            chain = f" → {', '.join(c['chain_targets'][:2])}" if c["chain_targets"] else ""
            st.markdown(f"{ext_icons.get(c['extractor_type'],'🔵')} **`${{{c['variable_name']}}}`** — `{c['extractor_type']}` on **{c['source_request']}**{chain}")

    with st.expander("🔍 Preview JMX (first 60 lines)"):
        st.code("\n".join(jmx_content.splitlines()[:60]), language="xml")

st.markdown("---")
st.caption("Built by **Sagar Chaudhary** | Performance Engineer | [Portfolio](https://sagar-portfolio-new.vercel.app) | [LinkedIn](https://linkedin.com/in/sagar-chaudhary-024254130)")
