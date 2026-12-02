
import win32evtlog
import xml.etree.ElementTree as ET

from datetime import datetime, timezone


# ======================================
# SENTINELX WINDOWS EVENT COLLECTOR
# ======================================

LOG_TYPE = "Security"

EVENT_SUCCESS = 4624
EVENT_FAILURE = 4625

BATCH_SIZE = 100
FETCH_SIZE = 20


# ======================================
# EVENT XML PARSER
# ======================================

def parse_event_xml(event):

    xml_data = win32evtlog.EvtRender(
        event,
        win32evtlog.EvtRenderEventXml
    )

    root = ET.fromstring(xml_data)

    namespace = {
        "e": "http://schemas.microsoft.com/win/2004/08/events/event"
    }

    system = root.find("e:System", namespace)

    event_id = int(
        system.find("e:EventID", namespace).text
    )

    record_id = int(
        system.find("e:EventRecordID", namespace).text
    )

    time_node = system.find(
        "e:TimeCreated",
        namespace
    )

    timestamp = time_node.attrib.get("SystemTime", "")

    if timestamp:
        timestamp = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        ).astimezone(timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S"
        )

    event_data = {}

    for node in root.findall(
        ".//e:EventData/e:Data",
        namespace
    ):
        name = node.attrib.get("Name")

        if name:
            event_data[name] = node.text or ""

    return event_id, timestamp, record_id, event_data


# ======================================
# NORMALIZE WINDOWS EVENTS
# ======================================

def normalize_event(event_id, timestamp, record_id, data):

    if event_id == EVENT_SUCCESS:

        event_type = "successful_login"

        username = (
            data.get("TargetUserName")
            or "UNKNOWN"
        )

    elif event_id == EVENT_FAILURE:

        event_type = "failed_login"

        username = (
            data.get("TargetUserName")
            or "UNKNOWN"
        )

    else:
        return None

    source_ip = (
        data.get("IpAddress")
        or "UNKNOWN"
    )

    return {
        "record_id": record_id,
        "timestamp": timestamp,
        "source_ip": source_ip,
        "username": username,
        "event": event_type,
        "windows_event_id": event_id,
        "logon_type": data.get("LogonType", "")
    }


# ======================================
# COLLECT WINDOWS SECURITY EVENTS
# ======================================

def collect_windows_events(
    limit=BATCH_SIZE,
    after_record_id=None
):
    """
    Collect Windows Security events.

    First collection:
        after_record_id=None
        Retrieves the latest matching events.

    Incremental collection:
        after_record_id=<last imported record ID>
        Retrieves only newer matching events.
    """

    if limit <= 0:
        return []

    if after_record_id is not None:
        after_record_id = int(after_record_id)

        if after_record_id < 0:
            raise ValueError(
                "after_record_id cannot be negative."
            )

        direction = win32evtlog.EvtQueryForwardDirection

        event_filter = (
            f"(EventID={EVENT_SUCCESS} or "
            f"EventID={EVENT_FAILURE}) and "
            f"EventRecordID > {after_record_id}"
        )

    else:
        direction = win32evtlog.EvtQueryReverseDirection

        event_filter = (
            f"EventID={EVENT_SUCCESS} or "
            f"EventID={EVENT_FAILURE}"
        )

    query = f"""
        <QueryList>
            <Query Id="0" Path="{LOG_TYPE}">
                <Select Path="{LOG_TYPE}">
                    *[System[{event_filter}]]
                </Select>
            </Query>
        </QueryList>
    """

    query_handle = win32evtlog.EvtQuery(
        LOG_TYPE,
        direction,
        query
    )

    collected_events = []

    try:

        while len(collected_events) < limit:

            remaining = limit - len(collected_events)

            event_handles = win32evtlog.EvtNext(
                query_handle,
                min(remaining, FETCH_SIZE)
            )

            if not event_handles:
                break

            try:

                for event_handle in event_handles:

                    try:

                        (
                            event_id,
                            timestamp,
                            record_id,
                            data
                        ) = parse_event_xml(event_handle)

                        normalized = normalize_event(
                            event_id,
                            timestamp,
                            record_id,
                            data
                        )

                        if normalized:
                            collected_events.append(normalized)

                    except Exception as error:

                        print(
                            f"Event parsing error: {error}"
                        )

            finally:

                for event_handle in event_handles:
                    try:
                        win32evtlog.EvtClose(event_handle)
                    except Exception:
                        pass

    finally:

        del query_handle

    # Keep incremental events in chronological order.
    collected_events.sort(
        key=lambda event: event["record_id"]
    )

    return collected_events


# ======================================
# RUN COLLECTOR TEST
# ======================================

if __name__ == "__main__":

    print("\n===================================")
    print(" SENTINELX WINDOWS EVENT COLLECTOR")
    print("===================================\n")

    events = collect_windows_events(limit=20)

    print(f"Events collected: {len(events)}")

    for event in events:

        print("\n-----------------------------------")

        print(f"Record ID: {event['record_id']}")
        print(f"Event ID: {event['windows_event_id']}")
        print(f"Timestamp: {event['timestamp']}")
        print(f"Username: {event['username']}")
        print(f"Source IP: {event['source_ip']}")
        print(f"Event: {event['event']}")
        print(f"Logon Type: {event['logon_type']}")

    print("\n===================================")
    print("COLLECTION COMPLETED")
    print("===================================")
