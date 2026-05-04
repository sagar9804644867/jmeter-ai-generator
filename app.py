import streamlit as st
import json
import re
from datetime import datetime
try:
    from graphql_introspection import introspect_graphql
    INTROSPECTION_AVAILABLE = True
except ImportError:
    INTROSPECTION_AVAILABLE = False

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
    h1, h2, h3 { color: #e2e8f0 !important; }
    .stTextArea textarea { background-color: #1a2035 !important; color: #e2e8f0 !important; }
    .stTextInput input  { background-color: #1a2035 !important; color: #e2e8f0 !important; }
</style>
""", unsafe_allow_html=True)

# ── Token patterns ────────────────────────────────────────────
TOKEN_PATTERNS = [
    {"name": "auth_token",     "keys": ["token","accessToken","access_token","authToken","jwt","idToken","id_token","Bearer"], "type": "JSON",     "scope": "AUTH"},
    {"name": "refresh_token",  "keys": ["refreshToken","refresh_token"],                                                       "type": "JSON",     "scope": "SESSION"},
    {"name": "session_id",     "keys": ["sessionId","session_id","sid","JSESSIONID","PHPSESSID"],                             "type": "JSON",     "scope": "SESSION"},
    {"name": "csrf_token",     "keys": ["csrf","csrfToken","csrf_token","_csrf","X-CSRF-Token","csrfmiddlewaretoken"],        "type": "REGEX",    "scope": "CSRF"},
    {"name": "customerN",       "keys": ["customerNo","customerId","customer_no","customerNumber"],                             "type": "BOUNDARY", "scope": "CHAIN"},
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
    overrides = {
        "csrf": r'name="_csrf"\s+content="([^"]+)"',
        "csrfToken": r'"csrfToken"\s*:\s*"([^"]+)"',
        "X-CSRF-Token": r'X-CSRF-Token["\s:]+([A-Za-z0-9_\-\.]+)',
    }
    return overrides.get(key, f'"{key}"\\s*:\\s*"([^"]+)"')

def generate_xpath(key):
    return f"//*[@name='{key}']/@value | //*[@id='{key}']/text()"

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
                    "left_boundary": f'"{key}":"',
                    "right_boundary": '"',
                    "extractor_type": pattern["type"], "scope": pattern["scope"],
                    "chain_targets": chain_targets,
                    "used_downstream": len(chain_targets) > 0,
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
                    "left_boundary": 'name="_csrf" value="',
                    "right_boundary": '"',
                    "extractor_type": "REGEX", "scope": "CSRF",
                    "chain_targets": [e.get("name","") for k,e in enumerate(endpoints) if k>i],
                    "used_downstream": True,
                })

        # Path variables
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
                    "left_boundary": f'"{var}":"',
                    "right_boundary": '"',
                    "extractor_type": "CSV", "scope": "CHAIN",
                    "chain_targets": [ep_name], "used_downstream": True,
                })
    return correlations


def generate_jsr223_preprocessor(ep_name, unique_vars):
    """Generate JSR223 PreProcessor with Java/Groovy for unique value generation per iteration"""
    if not unique_vars:
        return ""

    var_lines = "\n".join([f'vars.put("{v}", UUID.randomUUID().toString().replace("-", "").substring(0, 12));' for v in unique_vars])

    return f'''
        <!-- JSR223 PreProcessor: Auto-generate unique values per iteration for {ep_name} -->
        <JSR223PreProcessor guiclass="TestBeanGUI" testclass="JSR223PreProcessor" testname="Generate Unique Values - {ep_name}" enabled="true">
          <stringProp name="cacheKey">false</stringProp>
          <stringProp name="filename"></stringProp>
          <stringProp name="parameters"></stringProp>
          <stringProp name="script">
import java.util.UUID;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Random;

// ── Unique ID per iteration (no collision across threads) ──
String uniqueId = UUID.randomUUID().toString().replace("-", "").substring(0, 12);
vars.put("unique_id", uniqueId);

// ── Timestamp ──
String timestamp = new SimpleDateFormat("yyyyMMddHHmmssSSS").format(new Date());
vars.put("timestamp", timestamp);

// ── Thread-safe unique number ──
long threadNum = ctx.getThreadNum();
long iterCount = ctx.getVariables().getIteration();
String uniqueNum = threadNum + "_" + iterCount + "_" + System.currentTimeMillis();
vars.put("unique_num", uniqueNum);

// ── Random string (8 chars) ──
String chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
StringBuilder sb = new StringBuilder();
Random rnd = new Random();
for (int k = 0; k &lt; 8; k++) sb.append(chars.charAt(rnd.nextInt(chars.length())));
vars.put("random_str", sb.toString());

// ── Domain-specific unique values ──
{var_lines}

log.info("PreProcessor: unique_id=" + uniqueId + " | timestamp=" + timestamp + " | thread=" + threadNum);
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
    enable_loop      = config.get("enable_loop", False)
    loop_count       = config.get("loop_count", 5)
    enable_unique    = config.get("enable_unique", False)
    ts               = datetime.now().strftime("%Y%m%d_%H%M%S")

    corr_map = {}
    for c in correlations:
        corr_map.setdefault(c["source_index"], []).append(c)

    all_headers = {**headers, "Content-Type":"application/json", "Accept":"application/json"}
    if auth_type == "Bearer Token" and auth_token_val:
        all_headers["Authorization"] = f"Bearer {auth_token_val}"
    elif auth_type == "API Key" and auth_token_val:
        all_headers["x-api-key"] = auth_token_val
    elif auth_type == "Bearer Token (Dynamic)":
        all_headers["Authorization"] = "Bearer ${auth_token}"

    header_xml = "".join([
        f'\n          <elementProp name="" elementType="Header">'
        f'<stringProp name="Header.name">{k}</stringProp>'
        f'<stringProp name="Header.value">{v}</stringProp>'
        f'</elementProp>'
        for k, v in all_headers.items()
    ])

    csv_xml = f'''
      <CSVDataSet guiclass="TestBeanGUI" testclass="CSVDataSet" testname="CSV Data Set" enabled="true">
        <stringProp name="delimiter">,</stringProp>
        <stringProp name="fileEncoding">UTF-8</stringProp>
        <stringProp name="filename">{csv_file}</stringProp>
        <boolProp name="ignoreFirstLine">true</boolProp>
        <boolProp name="recycle">true</boolProp>
        <stringProp name="shareMode">shareMode.all</stringProp>
        <boolProp name="stopThread">false</boolProp>
        <stringProp name="variableNames">{csv_vars}</stringProp>
      </CSVDataSet><hashTree/>''' if enable_csv else ""

    # Build samplers
    samplers_xml = ""

    # Optional Loop Controller wrapper
    if enable_loop:
        samplers_xml += f'''
        <!-- Loop Controller wraps the business flow -->
        <LoopController guiclass="LoopControlPanel" testclass="LoopController" testname="Business Flow Loop" enabled="true">
          <boolProp name="LoopController.continue_forever">false</boolProp>
          <stringProp name="LoopController.loops">{loop_count}</stringProp>
        </LoopController>
        <hashTree>'''

    for idx, ep in enumerate(endpoints):
        ep_name     = ep.get("name", f"Request {idx+1}")
        ep_path     = ep.get("path", "/")
        ep_method   = ep.get("method", "GET")
        ep_body     = ep.get("body", "")
        ep_type     = ep.get("endpoint_type", "REST")  # REST or GraphQL
        use_body    = ep_method in ["POST","PUT","PATCH"] and ep_body

        # JSR223 PreProcessor for unique values
        unique_vars = []
        for c in corr_map.get(idx, []):
            if c["scope"] == "UNIQUE":
                unique_vars.append(c["variable_name"])

        preprocessor_xml = generate_jsr223_preprocessor(ep_name, unique_vars) if enable_unique and unique_vars else ""

        # Body XML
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

        # GraphQL specific header
        graphql_header = ""
        if ep_type == "GraphQL":
            graphql_header = f'''
          <HeaderManager guiclass="HeaderPanel" testclass="HeaderManager" testname="GraphQL Headers - {ep_name}" enabled="true">
            <collectionProp name="HeaderManager.headers">
              <elementProp name="" elementType="Header">
                <stringProp name="Header.name">Content-Type</stringProp>
                <stringProp name="Header.value">application/json</stringProp>
              </elementProp>
              <elementProp name="" elementType="Header">
                <stringProp name="Header.name">Accept</stringProp>
                <stringProp name="Header.value">application/json</stringProp>
              </elementProp>
            </collectionProp>
          </HeaderManager><hashTree/>'''

        # Build extractors
        extractors_xml = ""
        for corr in corr_map.get(idx, []):
            vn = corr["variable_name"]
            scope = corr["scope"]
            ext_type = corr["extractor_type"]

            if ext_type == "JSON":
                # RegexExtractor used for JSON — works in ALL JMeter versions, no plugin needed
                key = vn.replace("customerN", "customerNo")
                json_regex = f'"{key}"\\s*:\\s*"?([^,"\\\\}}]+)"?'
                extractors_xml += f'''
          <!-- RegEx Extract JSON: ${{{vn}}} [{scope}] chains to: {", ".join(corr["chain_targets"][:3])} -->
          <RegexExtractor guiclass="RegexExtractorGui" testclass="RegexExtractor" testname="JSON-RegEx - {vn}" enabled="true">
            <stringProp name="RegexExtractor.referenceName">{vn}</stringProp>
            <stringProp name="RegexExtractor.regex">{json_regex}</stringProp>
            <stringProp name="RegexExtractor.template">$1$</stringProp>
            <stringProp name="RegexExtractor.default">NOT_FOUND_{vn.upper()}</stringProp>
            <stringProp name="RegexExtractor.match_no">1</stringProp>
            <stringProp name="RegexExtractor.useHeaders">false</stringProp>
          </RegexExtractor>
          <hashTree/>'''

            elif ext_type == "REGEX":
                extractors_xml += f'''
          <!-- 🔍 RegEx Extractor: ${{{vn}}} [{scope}] -->
          <RegexExtractor guiclass="RegexExtractorGui" testclass="RegexExtractor" testname="RegEx Extract - {vn}" enabled="true">
            <stringProp name="RegexExtractor.referenceName">{vn}</stringProp>
            <stringProp name="RegexExtractor.regex">{corr["regex_pattern"]}</stringProp>
            <stringProp name="RegexExtractor.template">$1$</stringProp>
            <stringProp name="RegexExtractor.default">NOT_FOUND_{vn.upper()}</stringProp>
            <stringProp name="RegexExtractor.match_no">1</stringProp>
            <stringProp name="RegexExtractor.useHeaders">false</stringProp>
          </RegexExtractor>
          <hashTree/>'''

            elif ext_type == "BOUNDARY":
                extractors_xml += f'''
          <!-- 🔲 Boundary Extractor: ${{{vn}}} [{scope}] — unique server value per iteration -->
          <BoundaryExtractor guiclass="BoundaryExtractorGui" testclass="BoundaryExtractor" testname="Boundary Extract - {vn}" enabled="true">
            <stringProp name="BoundaryExtractor.referenceName">{vn}</stringProp>
            <stringProp name="BoundaryExtractor.lboundary">{corr.get("left_boundary", f'"{vn}":"')}</stringProp>
            <stringProp name="BoundaryExtractor.rboundary">{corr.get("right_boundary", '"')}</stringProp>
            <stringProp name="BoundaryExtractor.defaultValues">NOT_FOUND_{vn.upper()}</stringProp>
            <stringProp name="BoundaryExtractor.match_no">1</stringProp>
            <boolProp name="BoundaryExtractor.useHeaders">false</boolProp>
          </BoundaryExtractor>
          <hashTree/>'''

            # XPath for CSRF
            if scope == "CSRF":
                extractors_xml += f'''
          <!-- 🌐 XPath Extractor: ${{{vn}}} [CSRF-HTML fallback] -->
          <XPathExtractor guiclass="XPathExtractorGui" testclass="XPathExtractor" testname="XPath Extract - {vn}" enabled="true">
            <stringProp name="XPathExtractor.refname">{vn}_xpath</stringProp>
            <stringProp name="XPathExtractor.xpathQuery">{corr["xpath_pattern"]}</stringProp>
            <stringProp name="XPathExtractor.default">NOT_FOUND</stringProp>
            <boolProp name="XPathExtractor.validate">false</boolProp>
            <boolProp name="XPathExtractor.tolerant">true</boolProp>
          </XPathExtractor>
          <hashTree/>'''

            # JSR223 PostProcessor chain validator
            if corr["used_downstream"]:
                extractors_xml += f'''
          <!-- 🔗 JSR223 PostProcessor: Chain Validate ${{{vn}}} → {", ".join(corr["chain_targets"][:2])} -->
          <JSR223PostProcessor guiclass="TestBeanGUI" testclass="JSR223PostProcessor" testname="Chain Validate - {vn}" enabled="true">
            <stringProp name="cacheKey">false</stringProp>
            <stringProp name="filename"></stringProp>
            <stringProp name="parameters"></stringProp>
            <stringProp name="script">
import org.apache.jmeter.threads.JMeterVariables;
String v = vars.get("{vn}");
if (v == null || v.startsWith("NOT_FOUND")) {{
    log.error("CORRELATION FAILED: {vn} not extracted. Check response structure.");
    SampleResult.setSuccessful(false);
    SampleResult.setResponseMessage("Correlation failed: {vn}");
}} else {{
    log.info("CORRELATION OK: {vn} = " + v.substring(0, Math.min(v.length(), 30)) + "...");
}}
            </stringProp>
            <stringProp name="scriptLanguage">java</stringProp>
          </JSR223PostProcessor>
          <hashTree/>'''

        # Assertions
        assertions_xml = ""
        if enable_assertions:
            assertions_xml = f'''
          <ResponseAssertion guiclass="AssertionGui" testclass="ResponseAssertion" testname="Assert 2xx - {ep_name}" enabled="true">
            <collectionProp name="Asserion.test_strings">
              <stringProp name="49586">200</stringProp>
              <stringProp name="49587">201</stringProp>
              <stringProp name="49588">204</stringProp>
            </collectionProp>
            <stringProp name="Assertion.custom_message">Expected 2xx for {ep_name}</stringProp>
            <stringProp name="Assertion.test_field">Assertion.response_code</stringProp>
            <boolProp name="Assertion.assume_success">false</boolProp>
            <intProp name="Assertion.test_type">40</intProp>
          </ResponseAssertion>
          <hashTree/>
          <DurationAssertion guiclass="DurationAssertionGui" testclass="DurationAssertion" testname="SLA - {ep_name}" enabled="true">
            <stringProp name="DurationAssertion.duration">{response_timeout}</stringProp>
          </DurationAssertion>
          <hashTree/>
          <!-- JSR223 Assertion: Validate response is not empty -->
          <JSR223Assertion guiclass="TestBeanGUI" testclass="JSR223Assertion" testname="Response Validate - {ep_name}" enabled="true">
            <stringProp name="cacheKey">false</stringProp>
            <stringProp name="filename"></stringProp>
            <stringProp name="parameters"></stringProp>
            <stringProp name="script">
String responseBody = prev.getResponseDataAsString();
if (responseBody == null || responseBody.trim().isEmpty()) {{
    AssertionResult.setFailure(true);
    AssertionResult.setFailureMessage("Empty response body for {ep_name}");
    log.error("Empty response: {ep_name}");
}} else if (responseBody.contains("error") || responseBody.contains("Error")) {{
    log.warn("Possible error in response for {ep_name}: " + responseBody.substring(0, Math.min(200, responseBody.length())));
}}
            </stringProp>
            <stringProp name="scriptLanguage">java</stringProp>
          </JSR223Assertion>
          <hashTree/>'''

        samplers_xml += f'''
        {preprocessor_xml}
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
          {graphql_header}
          {body_xml}
          {extractors_xml}
          {assertions_xml}
          <GaussianRandomTimer guiclass="GaussianRandomTimerGui" testclass="GaussianRandomTimer" testname="Think Time" enabled="true">
            <stringProp name="ConstantTimer.delay">${{THINK_TIME}}</stringProp>
            <stringProp name="RandomTimer.range">200</stringProp>
          </GaussianRandomTimer>
          <hashTree/>
        </hashTree>'''

    if enable_loop:
        samplers_xml += "\n        </hashTree>  <!-- End Loop Controller -->"

    return f'''<?xml version="1.0" encoding="UTF-8"?>
<jmeterTestPlan version="1.2" properties="5.0" jmeter="5.6.3">
  <hashTree>
    <TestPlan guiclass="TestPlanGui" testclass="TestPlan" testname="{plan_name}" enabled="true">
      <stringProp name="TestPlan.comments">Full Correlation + Boundary + JSR223 PreProcessor | Sagar Chaudhary | {ts}</stringProp>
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
        <ResultCollector guiclass="ViewResultsFullVisualizer" testclass="ResultCollector" testname="View Results Tree" enabled="false">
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
                    props = details.get("requestBody",{}).get("content",{}).get("application/json",{}).get("schema",{}).get("properties",{})
                    body = json.dumps({k: f"${{{k}}}" for k in list(props.keys())[:8]}, indent=2) if props else ""
                    endpoints.append({"name": details.get("summary", f"{method.upper()} {path}")[:60], "path": path, "method": method.upper(), "body": body, "response_sample": "", "content_type": "application/json", "endpoint_type": "REST"})
        return endpoints
    except:
        return []


# ── Sidebar ───────────────────────────────────────────────────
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
<span class='tag tag-orange'>Unique Value Gen</span>
    """, unsafe_allow_html=True)
    st.markdown("---")
    st.markdown("[Portfolio](https://sagar-portfolio-new.vercel.app) | [LinkedIn](https://linkedin.com/in/sagar-chaudhary-024254130)")

# ── Main ──────────────────────────────────────────────────────
st.markdown("# 🔧 JMeter AI Script Generator v3.0")
st.markdown("**Full Correlation Engine** — JSON · RegEx · XPath · Boundary · CSRF · JSR223 PreProcessor · Loop Controller · GraphQL")
st.markdown("---")

tab1, tab2, tab3, tab4, tab5 = st.tabs(["⚙️ Configuration", "📋 Endpoints + Responses", "🔗 Correlation Map", "📄 Swagger Import", "🔮 GraphQL Auto-Import"])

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
        enable_loop   = st.checkbox("Loop Controller (wraps business flow)", value=False)
        loop_count    = st.number_input("Loop Count", value=5, min_value=1) if enable_loop else 5
    with co3:
        enable_unique = st.checkbox("JSR223 PreProcessor (unique values per iteration)", value=False)
        st.caption("Generates UUID, timestamp, random strings per iteration")

    csv_file = "testdata.csv"; csv_vars = "username,password"
    if enable_csv:
        csv_file = st.text_input("CSV File", value="testdata.csv")
        csv_vars = st.text_input("CSV Variables", value="username,password,userId")

    headers_input = st.text_area("Custom Headers (Key: Value per line)", placeholder="X-Tenant-Id: tenant123", height=80)

with tab2:
    st.markdown('<p class="section-header">📋 Endpoints + Response Samples</p>', unsafe_allow_html=True)
    st.info("💡 Paste actual response JSON — auto-detects tokens, IDs, customerNo, CSRF, server-unique values and selects correct extractor type!")

    if "endpoints" not in st.session_state:
        st.session_state.endpoints = [
            {"name":"Userauthentication Token","path":"/api/auth/login","method":"POST",
             "body":'{"username":"${username}","password":"${password}"}',
             "response_sample":'{"data":{"token":"eyJhbGc...","userId":"usr_123","sessionId":"sess_abc"}}',
             "content_type":"application/json","endpoint_type":"REST"},
            {"name":"Create CM person","path":"/api/cm/v1/humans/graphql","method":"POST",
             "body":'{"query":"mutation{createHuman(human:{lastName:\\"${plastname}\\",firstName:\\"${pfirstname}\\",status:{entryId:${pstatus}},dateOfBirth:\\"${pdob}\\"}){customerNo}}"}',
             "response_sample":'{"data":{"createHuman":{"customerNo":3124}}}',
             "content_type":"application/json","endpoint_type":"GraphQL"},
            {"name":"Add Address to cm person","path":"/api/cm/v1/humans/graphql","method":"POST",
             "body":'{"query":"mutation{addAddress(addressInput:{customerNo:${customerN},street:\\"${pstreet}\\",city:\\"${pcity}\\",zipCode:\\"${pzipCode}\\"}){customerNo status}}"}',
             "response_sample":'{"data":{"addAddress":{"customerNo":3124,"status":"created"}}}',
             "content_type":"application/json","endpoint_type":"GraphQL"},
            {"name":"Update Address of cm person","path":"/api/cm/v1/humans/graphql","method":"POST",
             "body":'{"query":"mutation{updateAddress(addressInput:{customerNo:${customerN},street:\\"${pstreet}\\",city:\\"${pcity}\\"}){customerNo status}}"}',
             "response_sample":'{"data":{"updateAddress":{"customerNo":3124,"status":"updated"}}}',
             "content_type":"application/json","endpoint_type":"GraphQL"},
            {"name":"Generate UAS Operator for cm person","path":"/api/cm/v1/humans/graphql","method":"POST",
             "body":'{"query":"mutation{generateUasOperator(input:{customerNo:${customerN}}){customerNo uasOperatorRegNo uasOperatorRegNoSecretKey uasOperatorRegDate validFrom validUntil status}}"}',
             "response_sample":'{"data":{"generateUasOperator":{"customerNo":3124,"uasOperatorRegNo":"UAS-2025-001","uasOperatorRegNoSecretKey":"KEY123","uasOperatorRegDate":"2025-01-01","validFrom":"2025-01-01","validUntil":"2026-01-01","status":"active"}}}',
             "content_type":"application/json","endpoint_type":"GraphQL"},
            {"name":"update UAS Operator for cm person","path":"/api/cm/v1/humans/graphql","method":"POST",
             "body":'{"query":"mutation{updateRpasData(rpasInput:{customerNo:${customerN},uasOperatorRegNo:\\"${puasOperatorRegNo}\\",uasOperatorRegNoSecretKey:\\"${puasOperatorRegNoSecretKey}\\",uasOperatorRegDate:\\"${uasOperatorRegDate}\\",validFrom:\\"${pvalidFrom}\\",validUntil:\\"${pvalidUntil}\\"}){customerNo uasOperatorRegNo uasOperatorRegNoChecksum uasOperatorRegDate uasOperatorRegNoSecretKey validFrom validUntil status}}"}',
             "response_sample":'{"data":{"updateRpasData":{"customerNo":3124,"uasOperatorRegNo":"REG123","uasOperatorRegNoChecksum":"CHK456","status":"active"}}}',
             "content_type":"application/json","endpoint_type":"GraphQL"},
        ]

    for i, ep in enumerate(st.session_state.endpoints):
        with st.expander(f"{'🔷' if ep.get('endpoint_type') == 'GraphQL' else '🔹'} {ep['name']} — {ep['method']} {ep['path']}", expanded=(i==0)):
            ca,cb,cc = st.columns([3,1,2])
            with ca:
                st.session_state.endpoints[i]["name"]   = st.text_input("Name",   value=ep["name"],   key=f"n_{i}")
                st.session_state.endpoints[i]["path"]   = st.text_input("Path",   value=ep["path"],   key=f"p_{i}")
            with cb:
                st.session_state.endpoints[i]["method"] = st.selectbox("Method", ["GET","POST","PUT","DELETE","PATCH"], index=["GET","POST","PUT","DELETE","PATCH"].index(ep["method"]), key=f"m_{i}")
                st.session_state.endpoints[i]["endpoint_type"] = st.selectbox("Type", ["REST","GraphQL"], index=["REST","GraphQL"].index(ep.get("endpoint_type","REST")), key=f"et_{i}")
            with cc:
                if ep["method"] in ["POST","PUT","PATCH"]:
                    st.session_state.endpoints[i]["body"] = st.text_area("Request Body", value=ep["body"], key=f"b_{i}", height=120)
            st.session_state.endpoints[i]["response_sample"] = st.text_area(
                "📥 Paste Response JSON (auto-correlation + extractor type detection)",
                value=ep.get("response_sample",""), key=f"r_{i}", height=80)

    cb1,cb2 = st.columns(2)
    with cb1:
        if st.button("➕ Add Endpoint"):
            st.session_state.endpoints.append({"name":f"Request {len(st.session_state.endpoints)+1}","path":"/api/endpoint","method":"POST","body":"","response_sample":"","content_type":"application/json","endpoint_type":"REST"})
            st.rerun()
    with cb2:
        if st.button("🗑️ Remove Last") and len(st.session_state.endpoints) > 1:
            st.session_state.endpoints.pop()
            st.rerun()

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
            with st.expander(f"{scope_icon.get(c['scope'],'⚪')} {ext_icon.get(c['extractor_type'],'📊')} `${{{c['variable_name']}}}` — {c['extractor_type']} from **{c['source_request']}** [{c['scope']}]"):
                cl1,cl2 = st.columns(2)
                with cl1:
                    st.markdown(f"**Extractor:** `{c['extractor_type']}`")
                    st.markdown(f"**JSON Path:** `{c['json_path']}`")
                    if c["extractor_type"] == "BOUNDARY":
                        st.markdown(f"**Left boundary:** `{c.get('left_boundary','')}`")
                        st.markdown(f"**Right boundary:** `{c.get('right_boundary','')}`")
                with cl2:
                    st.markdown(f"**RegEx:** `{c['regex_pattern'][:60]}`")
                    if c["chain_targets"]:
                        st.markdown(f"**Chains to:** {', '.join(c['chain_targets'])}")
                    st.markdown(f"**Scope:** `{c['scope']}`")
    else:
        st.info("Click **Analyse Correlations** above.")
        st.markdown("""
**Auto-selects correct extractor type:**
- 📊 **JSON Extractor** — tokens, userIds, sessionIds
- 🔍 **RegEx Extractor** — CSRF tokens, HTML values
- 🔲 **Boundary Extractor** — customerNo, serverId, unique server-generated values
- 🌐 **XPath Extractor** — CSRF from HTML forms
- 🔗 **JSR223 PostProcessor** — validates chain after each extraction
- ⚡ **JSR223 PreProcessor** — generates UUID/timestamp/unique values before each request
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
            st.error("❌ Could not parse.")

# ── Generate ──────────────────────────────────────────────────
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
        "csv_file":csv_file if enable_csv else "",
        "csv_vars":csv_vars if enable_csv else "",
        "response_timeout":response_timeout, "connect_timeout":connect_timeout,
        "enable_loop":enable_loop, "loop_count":loop_count,
        "enable_unique":enable_unique,
    }

    with st.spinner("⚡ Generating JMX with full correlation engine v3.0..."):
        jmx_content = generate_jmx(config, correlations)

    st.success(f"✅ JMX generated! {len(config['endpoints'])} endpoints · {len(correlations)} correlations · {len(jmx_content.split(chr(10)))} lines")

    fname = f"{plan_name.replace(' ','_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.jmx"
    st.download_button("📥 Download JMX File", data=jmx_content, file_name=fname, mime="application/xml", use_container_width=True)

    if correlations:
        st.markdown('<p class="section-header">🔗 Correlation Summary</p>', unsafe_allow_html=True)
        ext_icons = {"JSON":"📊","REGEX":"🔍","BOUNDARY":"🔲","CSV":"📄","XPATH":"🌐"}
        for c in correlations:
            chain = f" → {', '.join(c['chain_targets'][:2])}" if c["chain_targets"] else ""
            st.markdown(f"{ext_icons.get(c['extractor_type'],'🔵')} **`${{{c['variable_name']}}}`** — `{c['extractor_type']}` on **{c['source_request']}**{chain}")

    with st.expander("🔍 Preview JMX (first 80 lines)"):
        st.code("\n".join(jmx_content.split("\n")[:80]), language="xml")

    cs1,cs2,cs3,cs4 = st.columns(4)
    with cs1: st.metric("Endpoints", len(config["endpoints"]))
    with cs2: st.metric("Correlations", len(correlations))
    with cs3: st.metric("Virtual Users", threads)
    with cs4: st.metric("JMX Lines", len(jmx_content.split("\n")))

st.markdown("---")
st.caption("Built by **Sagar Chaudhary** | Performance Engineering Lead @ PwC India | [Portfolio](https://sagar-portfolio-new.vercel.app) | [LinkedIn](https://linkedin.com/in/sagar-chaudhary-024254130)")


# ── GraphQL Introspection Engine ──────────────────────────────
