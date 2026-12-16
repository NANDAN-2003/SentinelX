const EVENT_CODE_TITLES: Record<string, string> = {
  "1": "Sysmon Process Creation",
  "3": "Sysmon Network Connection",
  "104": "Windows System Log Cleared",
  "1102": "Windows Security Audit Log Cleared",
  "4104": "PowerShell Script Block Execution",
  "4624": "Successful Windows Logon",
  "4625": "Failed Windows Logon Attempt",
  "4634": "Windows Account Logoff",
  "4648": "Logon Using Explicit Credentials",
  "4672": "Special Privileges Assigned to New Logon",
  "4688": "New Windows Process Created",
  "4698": "Scheduled Task Created",
  "4720": "User Account Created",
  "4728": "Member Added to Global Security Group",
  "4732": "Member Added to Local Security Group",
  "4740": "User Account Locked Out",
};

const LOGON_TYPE_NAMES: Record<string, string> = {
  "2": "Interactive (Console)",
  "3": "Network",
  "4": "Batch",
  "5": "Service",
  "7": "Unlock",
  "8": "NetworkCleartext",
  "10": "RemoteInteractive (RDP)",
  "11": "CachedInteractive",
};

export interface FormattedSplunkEvent {
  title: string;
  headline: string;
  details: { label: string; value: string }[];
  fullMessage: string;
  formattedTime: string;
}

function firstNonEmpty(...values: unknown[]): string {
  for (const val of values) {
    if (Array.isArray(val)) {
      const joined = val.map((v) => String(v).trim()).filter((v) => v && v !== "-").join(", ");
      if (joined) return joined;
    } else if (val !== undefined && val !== null) {
      const s = String(val).trim();
      if (s && s !== "-" && s !== "null" && s !== "undefined") return s;
    }
  }
  return "";
}

function extractRawField(raw: string, pattern: RegExp): string {
  const match = raw.match(pattern);
  return match?.[1]?.trim() ?? "";
}

function formatTimestamp(rawTime: unknown): string {
  if (!rawTime) return "N/A";
  const str = String(rawTime).trim();
  const parsed = Date.parse(str);
  if (Number.isNaN(parsed)) return str;
  return new Date(parsed).toLocaleString();
}

export function formatSplunkEvent(row: Record<string, unknown>): FormattedSplunkEvent {
  const eventCode = firstNonEmpty(row.EventCode);
  const taskCategory = firstNonEmpty(row.TaskCategory, row.process, row.sourcetype);
  const raw = firstNonEmpty(row._raw);
  const message = firstNonEmpty(row.Message);

  const knownTitle = eventCode ? EVENT_CODE_TITLES[eventCode] : undefined;
  const title = knownTitle
    ? `${knownTitle} (Event ${eventCode})`
    : eventCode
      ? `${taskCategory || "Windows Event"} (Event ${eventCode})`
      : taskCategory || "Splunk Event";

  const account = firstNonEmpty(
    row.TargetUserName,
    row.target_user,
    row.user,
    row.Account_Name,
    extractRawField(raw, /Account Name:\s*([^\r\n]+)/i)
  );
  const sourceIp = firstNonEmpty(
    row.Source_Network_Address,
    row.IpAddress,
    row.src_ip,
    row.source_ip,
    extractRawField(raw, /Source Network Address:\s*([^\r\n]+)/i)
  );
  const logonTypeCode = firstNonEmpty(
    row.Logon_Type,
    row.LogonType,
    extractRawField(raw, /Logon Type:\s*([^\r\n]+)/i)
  );
  const logonTypeLabel = logonTypeCode
    ? LOGON_TYPE_NAMES[logonTypeCode]
      ? `${logonTypeCode} (${LOGON_TYPE_NAMES[logonTypeCode]})`
      : logonTypeCode
    : "";

  const processName = firstNonEmpty(
    row.New_Process_Name,
    row.Image,
    row.Process_Name,
    extractRawField(raw, /Process Name:\s*([^\r\n]+)/i)
  );
  const commandLine = firstNonEmpty(row.CommandLine, row.Process_Command_Line);
  const failureReason = firstNonEmpty(
    row.Failure_Reason,
    row.Status_Text,
    extractRawField(raw, /Failure Reason:\s*([^\r\n]+)/i)
  );

  const details: { label: string; value: string }[] = [];
  if (account) details.push({ label: "Account", value: account });
  if (sourceIp) details.push({ label: "Source IP", value: sourceIp });
  if (logonTypeLabel) details.push({ label: "Logon Type", value: logonTypeLabel });
  if (processName) details.push({ label: "Process", value: processName });
  if (commandLine) details.push({ label: "Command", value: commandLine });
  if (failureReason) details.push({ label: "Reason", value: failureReason });

  let headline = "";
  if (message) {
    const firstSentence = message
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line.length > 0 && !line.startsWith("Subject:"));
    if (firstSentence) headline = firstSentence;
  }
  if (!headline && raw) {
    const cleanLine = raw
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find(
        (line) =>
          line.length > 0 &&
          !line.startsWith("LogName=") &&
          !line.startsWith("SourceName=") &&
          !line.startsWith("EventType=") &&
          !line.startsWith("OpCode=") &&
          !line.startsWith("RecordNumber=") &&
          !line.startsWith("Keywords=") &&
          !/^\d{1,2}\/\d{1,2}\/\d{4}(\s|$)/.test(line)
      );
    headline = cleanLine || raw.slice(0, 160);
  }
  if (!headline) {
    headline = details.map((d) => `${d.label}: ${d.value}`).join(" | ") || "Event captured by Splunk";
  }

  const fullMessage = message || raw || JSON.stringify(row, null, 2);

  return {
    title,
    headline,
    details,
    fullMessage,
    formattedTime: formatTimestamp(row._time),
  };
}
