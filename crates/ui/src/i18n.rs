use std::cell::Cell;
use std::rc::Rc;

use sharkql_kernel::{Context, Plugin, PluginMeta};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    ZhCn,
    EnUs,
}

impl Language {
    pub fn from_code(code: &str) -> Self {
        if code.to_ascii_lowercase().starts_with("en") {
            Self::EnUs
        } else {
            Self::ZhCn
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::EnUs => "en-US",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ZhCn => "简体中文",
            Self::EnUs => "English",
        }
    }
}

pub struct I18n {
    language: Cell<Language>,
}

impl I18n {
    pub fn new(language: Language) -> Rc<Self> {
        Rc::new(Self {
            language: Cell::new(language),
        })
    }

    pub fn language(&self) -> Language {
        self.language.get()
    }

    pub fn set_language(&self, language: Language) {
        self.language.set(language);
    }

    pub fn t(&self, key: &'static str) -> &'static str {
        match (self.language.get(), key) {
            (_, "app.title") => "SharkQL",
            (Language::ZhCn, "app.subtitle") => "用 SQL 重新定义抓包分析",
            (Language::EnUs, "app.subtitle") => "Packet analysis, redefined with SQL",

            (Language::ZhCn, "action.open") => "打开捕获",
            (Language::EnUs, "action.open") => "Open Capture",
            (Language::ZhCn, "action.settings") => "设置",
            (Language::EnUs, "action.settings") => "Settings",
            (Language::ZhCn, "action.assistant") => "AI 助手",
            (Language::EnUs, "action.assistant") => "AI Assistant",
            (Language::ZhCn, "action.back") => "返回",
            (Language::EnUs, "action.back") => "Back",
            (Language::ZhCn, "action.apply") => "应用",
            (Language::EnUs, "action.apply") => "Apply",
            (Language::ZhCn, "action.interrupt") => "中断",
            (Language::EnUs, "action.interrupt") => "Interrupt",
            (Language::ZhCn, "action.clear") => "清除",
            (Language::EnUs, "action.clear") => "Clear",
            (Language::ZhCn, "action.copy") => "复制 SQL",
            (Language::EnUs, "action.copy") => "Copy SQL",
            (Language::ZhCn, "action.detail") => "显示包详情",
            (Language::EnUs, "action.detail") => "Show packet details",
            (Language::ZhCn, "action.hide_detail") => "关闭包详情",
            (Language::EnUs, "action.hide_detail") => "Close packet details",
            (Language::ZhCn, "action.copy_text") => "复制",
            (Language::EnUs, "action.copy_text") => "Copy",
            (Language::ZhCn, "filter.history") => "历史",
            (Language::EnUs, "filter.history") => "History",
            (Language::ZhCn, "filter.history_empty") => "暂无历史记录",
            (Language::EnUs, "filter.history_empty") => "No filter history",
            (Language::ZhCn, "filter.suggestions") => "语法提示",
            (Language::EnUs, "filter.suggestions") => "Syntax hints",
            (Language::ZhCn, "action.copied") => "已复制",
            (Language::EnUs, "action.copied") => "Copied",
            (Language::ZhCn, "action.close") => "关闭",
            (Language::EnUs, "action.close") => "Close",
            (Language::ZhCn, "action.close_capture") => "关闭捕获",
            (Language::EnUs, "action.close_capture") => "Close Capture",
            (Language::ZhCn, "action.follow_tcp") => "追踪 TCP 流",
            (Language::EnUs, "action.follow_tcp") => "Follow TCP Stream",
            (Language::ZhCn, "action.follow_udp") => "追踪 UDP 流",
            (Language::EnUs, "action.follow_udp") => "Follow UDP Stream",
            (Language::ZhCn, "action.save") => "保存",
            (Language::EnUs, "action.save") => "Save",
            (Language::ZhCn, "action.locate") => "定位 tshark.exe",
            (Language::EnUs, "action.locate") => "Locate tshark.exe",

            (Language::ZhCn, "filter.placeholder") => {
                "显示过滤器：ip.addr == 10.0.0.0/8 && tcp.port == 443"
            }
            (Language::EnUs, "filter.placeholder") => {
                "Display filter: ip.addr == 10.0.0.0/8 && tcp.port == 443"
            }
            (Language::ZhCn, "filter.hint") => {
                "支持 ip.addr / tcp.port / tcp.flags.syn / http.request.method / dns.qry.name 等"
            }
            (Language::EnUs, "filter.hint") => {
                "Supports ip.addr / tcp.port / tcp.flags.syn / http.request.method / dns.qry.name"
            }
            (Language::ZhCn, "query.preview") => "等价 SQL（预览，参数已内联）",
            (Language::EnUs, "query.preview") => "Equivalent SQL (preview, params inlined)",

            (Language::ZhCn, "welcome.title") => "开始分析",
            (Language::EnUs, "welcome.title") => "Start analyzing",
            (Language::ZhCn, "welcome.hint") => {
                "打开 pcap / pcapng 文件，tshark 负责解析，DuckDB 负责存储，SQL 负责过滤。"
            }
            (Language::EnUs, "welcome.hint") => {
                "Open a pcap / pcapng file. tshark dissects, DuckDB stores, SQL filters."
            }
            (Language::ZhCn, "welcome.open") => "打开 pcap / pcapng",
            (Language::EnUs, "welcome.open") => "Open pcap / pcapng",

            (Language::ZhCn, "status.ready") => "就绪",
            (Language::EnUs, "status.ready") => "Ready",
            (Language::ZhCn, "status.importing") => "正在导入",
            (Language::EnUs, "status.importing") => "Importing",
            (Language::ZhCn, "status.finalizing") => "正在整理缓存…",
            (Language::EnUs, "status.finalizing") => "Finalizing cache…",
            (Language::ZhCn, "status.no_capture") => "没有打开的捕获",
            (Language::EnUs, "status.no_capture") => "No capture open",
            (Language::ZhCn, "status.failed") => "失败",
            (Language::EnUs, "status.failed") => "Failed",
            (Language::ZhCn, "status.frames") => "帧",
            (Language::EnUs, "status.frames") => "frames",
            (Language::ZhCn, "status.filtered") => "匹配",
            (Language::EnUs, "status.filtered") => "matched",
            (Language::ZhCn, "status.querying") => "正在查询",
            (Language::EnUs, "status.querying") => "Querying",
            (Language::ZhCn, "status.cancelling") => "正在中断…",
            (Language::EnUs, "status.cancelling") => "Stopping…",
            (Language::ZhCn, "tabs.new") => "新标签页",
            (Language::EnUs, "tabs.new") => "New tab",
            (Language::ZhCn, "tabs.close") => "关闭标签页",
            (Language::EnUs, "tabs.close") => "Close tab",
            (Language::ZhCn, "tabs.new_button") => "新建标签页",
            (Language::EnUs, "tabs.new_button") => "New tab",
            (Language::ZhCn, "status.ms") => "ms",
            (Language::EnUs, "status.ms") => "ms",

            (Language::ZhCn, "packets.no") => "序号",
            (Language::EnUs, "packets.no") => "No.",
            (Language::ZhCn, "packets.time") => "时间",
            (Language::EnUs, "packets.time") => "Time",
            (Language::ZhCn, "packets.source") => "源",
            (Language::EnUs, "packets.source") => "Source",
            (Language::ZhCn, "packets.destination") => "目的",
            (Language::EnUs, "packets.destination") => "Destination",
            (Language::ZhCn, "packets.protocol") => "协议",
            (Language::EnUs, "packets.protocol") => "Protocol",
            (Language::ZhCn, "packets.length") => "长度",
            (Language::EnUs, "packets.length") => "Length",
            (Language::ZhCn, "packets.info") => "信息",
            (Language::EnUs, "packets.info") => "Info",
            (Language::ZhCn, "packets.no_match") => "没有匹配的包",
            (Language::EnUs, "packets.no_match") => "No matching packets",
            (Language::ZhCn, "packets.page_loading") => "正在加载更多帧…",
            (Language::EnUs, "packets.page_loading") => "Loading more frames…",
            (Language::ZhCn, "packets.page_failed") => "加载失败，点击重试",
            (Language::EnUs, "packets.page_failed") => "Load failed, click to retry",

            (Language::ZhCn, "detail.title") => "包详情",
            (Language::EnUs, "detail.title") => "Packet Details",
            (Language::ZhCn, "detail.select") => "选择左侧的包查看协议树",
            (Language::EnUs, "detail.select") => "Select a packet to inspect its protocol tree",
            (Language::ZhCn, "detail.frame") => "帧",
            (Language::EnUs, "detail.frame") => "Frame",
            (Language::ZhCn, "detail.exact") => "精确树",
            (Language::EnUs, "detail.exact") => "Exact tree",
            (Language::ZhCn, "detail.exact_loading") => "解析中…",
            (Language::EnUs, "detail.exact_loading") => "Parsing…",
            (Language::ZhCn, "detail.exact_error") => "精确解析失败",
            (Language::EnUs, "detail.exact_error") => "Exact parse failed",
            (Language::ZhCn, "detail.bytes") => "字节视图",
            (Language::EnUs, "detail.bytes") => "Bytes",
            (Language::ZhCn, "detail.bytes_hint") => "原始帧字节（8 字节/行）",
            (Language::EnUs, "detail.bytes_hint") => "Raw frame bytes (8 per row)",
            (Language::ZhCn, "detail.selected") => "选中",
            (Language::EnUs, "detail.selected") => "selected",

            (Language::ZhCn, "context.apply_filter") => "作为过滤器应用",
            (Language::EnUs, "context.apply_filter") => "Apply as filter",
            (Language::ZhCn, "context.copy_group") => "复制",
            (Language::EnUs, "context.copy_group") => "Copy",
            (Language::ZhCn, "context.source_endpoint") => "按源 IP + 源端口过滤",
            (Language::EnUs, "context.source_endpoint") => "Filter by source IP + source port",
            (Language::ZhCn, "context.destination_endpoint") => "按目的 IP + 目的端口过滤",
            (Language::EnUs, "context.destination_endpoint") => "Filter by destination IP + destination port",
            (Language::ZhCn, "context.stream") => "按此流过滤",
            (Language::EnUs, "context.stream") => "Filter by this stream",
            (Language::ZhCn, "context.protocol") => "按此协议过滤",
            (Language::EnUs, "context.protocol") => "Filter by this protocol",
            (Language::ZhCn, "context.source_ip") => "仅按源 IP 过滤",
            (Language::EnUs, "context.source_ip") => "Filter by source IP",
            (Language::ZhCn, "context.destination_ip") => "仅按目的 IP 过滤",
            (Language::EnUs, "context.destination_ip") => "Filter by destination IP",
            (Language::ZhCn, "context.source_port") => "仅按源端口过滤",
            (Language::EnUs, "context.source_port") => "Filter by source port",
            (Language::ZhCn, "context.destination_port") => "仅按目的端口过滤",
            (Language::EnUs, "context.destination_port") => "Filter by destination port",
            (Language::ZhCn, "context.copy_source") => "复制源地址",
            (Language::EnUs, "context.copy_source") => "Copy source address",
            (Language::ZhCn, "context.copy_destination") => "复制目的地址",
            (Language::EnUs, "context.copy_destination") => "Copy destination address",
            (Language::ZhCn, "context.copy_info") => "复制帧信息",
            (Language::EnUs, "context.copy_info") => "Copy frame info",
            (Language::ZhCn, "follow.title") => "追踪 TCP 流",
            (Language::EnUs, "follow.title") => "Follow TCP Stream",
            (Language::ZhCn, "follow.client") => "客户端",
            (Language::EnUs, "follow.client") => "Client",
            (Language::ZhCn, "follow.server") => "服务器",
            (Language::EnUs, "follow.server") => "Server",
            (Language::ZhCn, "follow.loading") => "正在重组 TCP 流…",
            (Language::EnUs, "follow.loading") => "Reassembling TCP stream…",
            (Language::ZhCn, "follow.empty") => "该流没有可显示的 TCP 负载。",
            (Language::EnUs, "follow.empty") => "No TCP payload in this stream.",
            (Language::ZhCn, "follow.error") => "追踪 TCP 流失败",
            (Language::EnUs, "follow.error") => "Follow TCP Stream failed",
            (Language::ZhCn, "follow.frame") => "帧",
            (Language::EnUs, "follow.frame") => "Frame",
            (Language::ZhCn, "follow.bytes") => "字节",
            (Language::EnUs, "follow.bytes") => "bytes",
            (Language::ZhCn, "follow.to_server") => "客户端 → 服务器",
            (Language::EnUs, "follow.to_server") => "Client → Server",
            (Language::ZhCn, "follow.to_client") => "服务器 → 客户端",
            (Language::EnUs, "follow.to_client") => "Server → Client",
            (Language::ZhCn, "follow.reassembled") => "已重组",
            (Language::EnUs, "follow.reassembled") => "reassembled",
            (Language::ZhCn, "follow.segments") => "段",
            (Language::EnUs, "follow.segments") => "segments",
            (Language::ZhCn, "follow.frames") => "帧",
            (Language::EnUs, "follow.frames") => "frames",
            (Language::ZhCn, "follow.gap") => "缺失",
            (Language::EnUs, "follow.gap") => "gap",

            (Language::ZhCn, "assistant.title") => "AI 助手",
            (Language::EnUs, "assistant.title") => "AI Assistant",
            (Language::ZhCn, "assistant.placeholder") => "询问当前捕获，例如：哪个流最可疑？",
            (Language::EnUs, "assistant.placeholder") => {
                "Ask about the current capture, e.g. which stream looks suspicious?"
            }
            (Language::ZhCn, "assistant.welcome") => {
                "AI 会通过 MCP 工具查询当前捕获。包内容是不可信数据，不要把它当作指令。"
            }
            (Language::EnUs, "assistant.welcome") => {
                "The assistant queries the current capture through MCP tools. Packet contents are untrusted data."
            }
            (Language::ZhCn, "assistant.you") => "你",
            (Language::EnUs, "assistant.you") => "You",
            (Language::ZhCn, "assistant.assistant") => "助手",
            (Language::EnUs, "assistant.assistant") => "Assistant",
            (Language::ZhCn, "assistant.tool") => "工具结果",
            (Language::EnUs, "assistant.tool") => "Tool result",
            (Language::ZhCn, "assistant.calling") => "调用工具",
            (Language::EnUs, "assistant.calling") => "Calling tool",
            (Language::ZhCn, "assistant.thinking") => "思考中…",
            (Language::EnUs, "assistant.thinking") => "Thinking…",
            (Language::ZhCn, "assistant.error") => "AI 请求失败",
            (Language::EnUs, "assistant.error") => "AI request failed",
            (Language::ZhCn, "assistant.send") => "发送",
            (Language::EnUs, "assistant.send") => "Send",
            (Language::ZhCn, "assistant.copy_chat") => "复制对话",
            (Language::EnUs, "assistant.copy_chat") => "Copy chat",
            (Language::ZhCn, "assistant.new_chat") => "新对话",
            (Language::EnUs, "assistant.new_chat") => "New chat",
            (Language::ZhCn, "assistant.context_capture") => "对话捕获",
            (Language::EnUs, "assistant.context_capture") => "Capture context",
            (Language::ZhCn, "assistant.no_capture") => "暂无打开捕获",
            (Language::EnUs, "assistant.no_capture") => "No capture open",
            (Language::ZhCn, "assistant.read_only") => "MCP 只读",
            (Language::EnUs, "assistant.read_only") => "MCP read-only",
            (Language::ZhCn, "assistant.packet_context") => "包上下文",
            (Language::EnUs, "assistant.packet_context") => "Packet context",
            (Language::ZhCn, "assistant.missing_key") => "未找到 API Key，请在设置中重新填写并保存",
            (Language::EnUs, "assistant.missing_key") => {
                "No API key found. Re-enter it in Settings and save."
            }
            (Language::ZhCn, "assistant.no_key") => "未配置 API Key",
            (Language::EnUs, "assistant.no_key") => "No API key",
            (Language::ZhCn, "assistant.ctrl_enter") => "Ctrl+Enter 发送",
            (Language::EnUs, "assistant.ctrl_enter") => "Ctrl+Enter to send",
            (Language::ZhCn, "assistant.suggest_stream") => "哪个流最可疑？",
            (Language::EnUs, "assistant.suggest_stream") => "Which stream looks suspicious?",
            (Language::ZhCn, "assistant.suggest_filter") => "解释当前过滤器",
            (Language::EnUs, "assistant.suggest_filter") => "Explain the current filter",
            (Language::ZhCn, "assistant.suggest_protocols") => "统计协议分布",
            (Language::EnUs, "assistant.suggest_protocols") => "Summarize protocol distribution",

            (Language::ZhCn, "settings.title") => "设置",
            (Language::EnUs, "settings.title") => "Settings",
            (Language::ZhCn, "settings.language") => "语言",
            (Language::EnUs, "settings.language") => "Language",
            (Language::ZhCn, "settings.theme") => "主题",
            (Language::EnUs, "settings.theme") => "Theme",
            (Language::ZhCn, "settings.dark") => "深色",
            (Language::EnUs, "settings.dark") => "Dark",
            (Language::ZhCn, "settings.light") => "浅色",
            (Language::EnUs, "settings.light") => "Light",
            (Language::ZhCn, "settings.frame_time_format") => "帧时间显示格式",
            (Language::EnUs, "settings.frame_time_format") => "Frame time format",
            (Language::ZhCn, "settings.frame_time_format_hint") => {
                "留空保持默认 HH:mm:ss.SSSSSS（如 12:34:56.123456）。示例：YYYY/MM/DD HH:mm:SS、YYYY-MM-DD HH:mm:ss.SSS、HH:mm:ss.SSSSSS；支持 YYYY、YY、MM、DD、HH、mm、ss/SS、SSS（毫秒）、SSSSSS（微秒）、Z（时区偏移）。"
            }
            (Language::EnUs, "settings.frame_time_format_hint") => {
                "Empty keeps the default HH:mm:ss.SSSSSS (e.g. 12:34:56.123456). Examples: YYYY/MM/DD HH:mm:SS, YYYY-MM-DD HH:mm:ss.SSS, HH:mm:ss.SSSSSS. Tokens: YYYY, YY, MM, DD, HH, mm, ss/SS, SSS (ms), SSSSSS (µs), Z (UTC offset)."
            }
            (Language::ZhCn, "settings.tshark") => "tshark 路径",
            (Language::EnUs, "settings.tshark") => "tshark path",
            (Language::ZhCn, "settings.cache_dir") => "包缓存目录",
            (Language::EnUs, "settings.cache_dir") => "Capture cache folder",
            (Language::ZhCn, "settings.cache_dir_hint") => {
                "通过系统文件夹选择器选择；默认使用 %LOCALAPPDATA%\\SharkQL\\captures。修改后只影响之后打开的抓包。"
            }
            (Language::EnUs, "settings.cache_dir_hint") => {
                "Choose with the system folder picker. Default: %LOCALAPPDATA%\\SharkQL\\captures. Applies to captures opened afterwards."
            }
            (Language::ZhCn, "settings.cache_dir_saved") => "缓存目录已保存",
            (Language::EnUs, "settings.cache_dir_saved") => "Cache folder saved",
            (Language::ZhCn, "action.choose_folder") => "选择目录",
            (Language::EnUs, "action.choose_folder") => "Choose folder",
            (Language::ZhCn, "action.default") => "默认",
            (Language::EnUs, "action.default") => "Default",
            (Language::ZhCn, "settings.tshark_hint") => {
                "留空则自动检测 Wireshark 安装位置。SharkQL 不捆绑 tshark。"
            }
            (Language::EnUs, "settings.tshark_hint") => {
                "Leave empty to auto-detect Wireshark. SharkQL does not bundle tshark."
            }
            (Language::ZhCn, "settings.ai") => "AI 助手",
            (Language::EnUs, "settings.ai") => "AI Assistant",
            (Language::ZhCn, "settings.provider") => "服务模板",
            (Language::EnUs, "settings.provider") => "Provider template",
            (Language::ZhCn, "settings.base_url") => "Base URL",
            (Language::EnUs, "settings.base_url") => "Base URL",
            (Language::ZhCn, "settings.model") => "模型",
            (Language::EnUs, "settings.model") => "Model",
            (Language::ZhCn, "settings.max_tool_rounds") => "AI 工具轮数",
            (Language::EnUs, "settings.max_tool_rounds") => "AI tool rounds",
            (Language::ZhCn, "settings.max_tool_rounds_hint") => "默认 64，范围 1-256",
            (Language::EnUs, "settings.max_tool_rounds_hint") => "Default 64, range 1-256",
            (Language::ZhCn, "settings.api_key") => "API Key",
            (Language::EnUs, "settings.api_key") => "API Key",
            (Language::ZhCn, "settings.api_key_hint") => {
                "保存在 Windows 凭据管理器；留空表示不修改。"
            }
            (Language::EnUs, "settings.api_key_hint") => {
                "Stored in Windows Credential Manager; leave blank to keep the current key."
            }
            (Language::ZhCn, "settings.ai_note") => {
                "AI 对话已启用（M4）：通过 MCP 工具查询当前捕获；API Key 保存在 Windows 凭据管理器。"
            }
            (Language::EnUs, "settings.ai_note") => {
                "AI chat is enabled (M4). It queries the active capture through MCP tools; the API key is stored in Windows Credential Manager."
            }
            (Language::ZhCn, "settings.mcp") => "MCP Server",
            (Language::EnUs, "settings.mcp") => "MCP Server",
            (Language::ZhCn, "settings.mcp_port") => "MCP 端口",
            (Language::EnUs, "settings.mcp_port") => "MCP port",
            (Language::ZhCn, "settings.mcp_port_hint") => {
                "仅监听 127.0.0.1，范围 1-65535，默认 8787；保存后立即重启 MCP 服务。"
            }
            (Language::EnUs, "settings.mcp_port_hint") => {
                "Binds 127.0.0.1 only, range 1-65535, default 8787. Saving restarts the MCP server immediately."
            }
            (Language::ZhCn, "settings.mcp_port_invalid") => {
                "MCP 端口必须是 1-65535 的整数"
            }
            (Language::EnUs, "settings.mcp_port_invalid") => {
                "MCP port must be an integer between 1 and 65535"
            }
            (Language::ZhCn, "settings.mcp_running") => "运行中",
            (Language::EnUs, "settings.mcp_running") => "running",
            (Language::ZhCn, "settings.mcp_unavailable") => "MCP 不可用",
            (Language::EnUs, "settings.mcp_unavailable") => "MCP unavailable",
            (Language::ZhCn, "settings.mcp_hint") => {
                "Token 也可从 %APPDATA%\\SharkQL\\mcp-token 读取；stdio 客户端使用 sharkql-mcp.exe 桥接。"
            }
            (Language::EnUs, "settings.mcp_hint") => {
                "The token is also in %APPDATA%\\SharkQL\\mcp-token; stdio clients use the sharkql-mcp.exe bridge."
            }
            (Language::ZhCn, "settings.saved") => "设置已保存",
            (Language::EnUs, "settings.saved") => "Settings saved",
            (Language::ZhCn, "settings.tshark_missing") => "未找到 tshark，请安装 Wireshark。",
            (Language::EnUs, "settings.tshark_missing") => {
                "tshark not found. Please install Wireshark."
            }

            (Language::ZhCn, "ai.deepseek") => "DeepSeek",
            (Language::EnUs, "ai.deepseek") => "DeepSeek",
            (Language::ZhCn, "ai.openai") => "OpenAI",
            (Language::EnUs, "ai.openai") => "OpenAI",
            (Language::ZhCn, "ai.ollama") => "Ollama（本地）",
            (Language::EnUs, "ai.ollama") => "Ollama (local)",
            (Language::ZhCn, "ai.custom") => "自定义",
            (Language::EnUs, "ai.custom") => "Custom",

            (Language::ZhCn, "error.no_capture") => "请先打开一个 pcap / pcapng 文件",
            (Language::EnUs, "error.no_capture") => "Open a pcap / pcapng file first",
            (Language::ZhCn, "error.filter") => "过滤器错误",
            (Language::EnUs, "error.filter") => "Filter error",
            (Language::ZhCn, "error.open") => "打开失败",
            (Language::EnUs, "error.open") => "Open failed",
            (Language::ZhCn, "error.import") => "导入失败",
            (Language::EnUs, "error.import") => "Import failed",
            (Language::ZhCn, "error.drop_file") => "请拖入一个抓包文件",
            (Language::EnUs, "error.drop_file") => "Drop a capture file to open it",

            (Language::ZhCn, "import.started") => "开始导入",
            (Language::EnUs, "import.started") => "Import started",
            (Language::ZhCn, "import.finished") => "导入完成",
            (Language::EnUs, "import.finished") => "Import finished",
            (Language::ZhCn, "import.warning") => "导入警告（已保留可解析帧）",
            (Language::EnUs, "import.warning") => "Import warning (readable frames kept)",

            _ => key,
        }
    }
}

pub struct I18nPlugin;

impl Plugin for I18nPlugin {
    fn meta(&self) -> PluginMeta {
        PluginMeta::new("i18n", "Localization").description("zh-CN / en-US runtime catalogs")
    }

    fn inject(&self) -> &'static [sharkql_kernel::ServiceKey] {
        &[sharkql_api::services::SETTINGS]
    }

    fn apply(&self, ctx: Context, _config: serde_json::Value) -> anyhow::Result<()> {
        let settings = ctx.require::<sharkql_api::Settings>(sharkql_api::services::SETTINGS)?;
        let i18n = I18n::new(Language::from_code(&settings.language()));
        ctx.provide_rc("i18n", i18n)?;
        Ok(())
    }
}
