#include "rescue/sensor_principal.hpp"

#include "rescue/collectors.hpp"

#ifndef RESCUE_HAVE_PIPEWIRE
#define RESCUE_HAVE_PIPEWIRE 0
#endif

#if RESCUE_HAVE_PIPEWIRE
// Some PipeWire releases expose callbacks through GNU statement expressions.
// Mark only those macro invocations with __extension__ so Clang keeps the
// normal pedantic checks for the rest of this translation unit.
#include <pipewire/pipewire.h>
#include <pipewire/client.h>
#include <pipewire/link.h>
#include <pipewire/node.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <list>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace rescue {
namespace {

const char* dictLookup(const spa_dict* dict, const char* key) {
    if (dict == nullptr || key == nullptr) return nullptr;
    for (std::uint32_t i = 0U; i < dict->n_items; ++i) {
        const spa_dict_item& item = dict->items[i];
        if (item.key != nullptr && std::strcmp(item.key, key) == 0) return item.value;
    }
    return nullptr;
}

std::string prop(const spa_dict* dict, const char* key) {
    const char* value = dictLookup(dict, key);
    return value == nullptr ? std::string{} : std::string(value);
}

std::uint64_t parseU64(const std::string& value) {
    if (value.empty()) return 0U;
    char* end = nullptr;
    errno = 0;
    const unsigned long long parsed = std::strtoull(value.c_str(), &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0') return 0U;
    return static_cast<std::uint64_t>(parsed);
}

bool parseObjectId(const std::string& value, std::uint32_t& out) {
    const std::uint64_t parsed = parseU64(value);
    if (parsed > static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max())) {
        return false;
    }
    out = static_cast<std::uint32_t>(parsed);
    return true;
}

int parseInt(const std::string& value) {
    if (value.empty()) return -1;
    char* end = nullptr;
    errno = 0;
    const long parsed = std::strtol(value.c_str(), &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0' || parsed <= 0L ||
        parsed > 1'000'000'000L) return -1;
    return static_cast<int>(parsed);
}

std::uint64_t currentStartTicks(int pid) {
    if (pid <= 0) return 0U;
    const ProcessInfo process = scanProcess(pid);
    return process.startTimeTicks;
}

MediaGraphObjectState nodeState(enum pw_node_state state) {
    switch (state) {
        case PW_NODE_STATE_SUSPENDED: return MediaGraphObjectState::Suspended;
        case PW_NODE_STATE_IDLE: return MediaGraphObjectState::Idle;
        case PW_NODE_STATE_RUNNING: return MediaGraphObjectState::Running;
        case PW_NODE_STATE_ERROR: return MediaGraphObjectState::Error;
        case PW_NODE_STATE_CREATING: return MediaGraphObjectState::Unknown;
    }
    return MediaGraphObjectState::Unknown;
}

MediaGraphLinkState linkState(enum pw_link_state state) {
    switch (state) {
        case PW_LINK_STATE_PAUSED: return MediaGraphLinkState::Paused;
        case PW_LINK_STATE_ACTIVE: return MediaGraphLinkState::Active;
        case PW_LINK_STATE_ERROR: return MediaGraphLinkState::Error;
        case PW_LINK_STATE_UNLINKED:
        case PW_LINK_STATE_INIT:
        case PW_LINK_STATE_NEGOTIATING:
        case PW_LINK_STATE_ALLOCATING:
            return MediaGraphLinkState::Unknown;
    }
    return MediaGraphLinkState::Unknown;
}

void updateNodeProperties(PipeWireNodeRecord& record, const spa_dict* props) {
    if (props == nullptr) return;
    const std::string serial = prop(props, PW_KEY_OBJECT_SERIAL);
    if (!serial.empty()) record.objectSerial = parseU64(serial);
    const std::string client = prop(props, PW_KEY_CLIENT_ID);
    if (!client.empty()) {
        const std::uint64_t parsed = parseU64(client);
        if (parsed <= static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max())) {
            record.clientId = static_cast<std::uint32_t>(parsed);
        }
    }
    const std::string pid = prop(props, PW_KEY_APP_PROCESS_ID);
    if (!pid.empty()) record.applicationPid = parseInt(pid);
    const std::string securePid = prop(props, PW_KEY_SEC_PID);
    if (!securePid.empty()) record.securePid = parseInt(securePid);
    const std::string secureUid = prop(props, PW_KEY_SEC_UID);
    if (!secureUid.empty()) record.secureUid = parseInt(secureUid);
    record.securityLabel = prop(props, PW_KEY_SEC_LABEL);
    record.mediaClass = prop(props, PW_KEY_MEDIA_CLASS);
    record.mediaRole = prop(props, PW_KEY_MEDIA_ROLE);
    record.mediaName = prop(props, PW_KEY_MEDIA_NAME);
    record.nodeName = prop(props, PW_KEY_NODE_NAME);
    record.applicationName = prop(props, PW_KEY_APP_NAME);
    record.applicationId = prop(props, PW_KEY_APP_ID);
    record.processBinary = prop(props, PW_KEY_APP_PROCESS_BINARY);
    record.deviceApi = prop(props, PW_KEY_DEVICE_API);
    record.deviceFormFactor = prop(props, PW_KEY_DEVICE_FORM_FACTOR);
    record.deviceDescription = prop(props, PW_KEY_DEVICE_DESCRIPTION);
    record.alsaPath = prop(props, "api.alsa.path");
    record.v4l2Path = prop(props, "api.v4l2.path");
    record.libcameraPath = prop(props, "api.libcamera.path");
}

void updateClientProperties(PipeWireClientRecord& record, const spa_dict* props) {
    if (props == nullptr) return;
    const std::string serial = prop(props, PW_KEY_OBJECT_SERIAL);
    if (!serial.empty()) record.objectSerial = parseU64(serial);
    const std::string pid = prop(props, PW_KEY_APP_PROCESS_ID);
    if (!pid.empty()) record.applicationPid = parseInt(pid);
    const std::string securePid = prop(props, PW_KEY_SEC_PID);
    if (!securePid.empty()) record.securePid = parseInt(securePid);
    const std::string secureUid = prop(props, PW_KEY_SEC_UID);
    if (!secureUid.empty()) record.secureUid = parseInt(secureUid);
    const std::string label = prop(props, PW_KEY_SEC_LABEL);
    if (!label.empty()) record.securityLabel = label;
    const std::string appName = prop(props, PW_KEY_APP_NAME);
    if (!appName.empty()) record.applicationName = appName;
    const std::string appId = prop(props, PW_KEY_APP_ID);
    if (!appId.empty()) record.applicationId = appId;
    const std::string binary = prop(props, PW_KEY_APP_PROCESS_BINARY);
    if (!binary.empty()) record.processBinary = binary;
}

struct Observer;
struct ClientBinding {
    Observer* owner{nullptr};
    std::uint32_t id{0U};
    pw_client* proxy{nullptr};
    spa_hook listener{};
};
struct NodeBinding {
    Observer* owner{nullptr};
    std::uint32_t id{0U};
    pw_node* proxy{nullptr};
    spa_hook listener{};
};
struct LinkBinding {
    Observer* owner{nullptr};
    std::uint32_t id{0U};
    pw_link* proxy{nullptr};
    spa_hook listener{};
};

struct Observer {
    PipeWireGraphLimits limits;
    PipeWireGraphSnapshot snapshot;
    pw_main_loop* loop{nullptr};
    pw_context* context{nullptr};
    pw_core* core{nullptr};
    pw_registry* registry{nullptr};
    spa_hook coreListener{};
    spa_hook registryListener{};
    int syncSequence{-1};
    bool syncDone{false};
    bool fatalError{false};
    std::list<ClientBinding> clientBindings;
    std::list<NodeBinding> nodeBindings;
    std::list<LinkBinding> linkBindings;
};

void appendBackendReason(PipeWireGraphSnapshot& snapshot, const std::string& reason) {
    if (reason.empty()) return;
    if (!snapshot.backendReason.empty()) snapshot.backendReason += "; ";
    snapshot.backendReason += reason;
}

void markCoverageFailure(Observer& observer, const char* objectType, std::uint32_t objectId,
                         const char* operation, int result) {
    ++observer.snapshot.coverageFailures;
    if (observer.snapshot.coverageFailures <= 8U) {
        std::string reason = "PipeWire coverage failure: ";
        reason += objectType == nullptr ? "object" : objectType;
        if (objectId != 0U) reason += " id=" + std::to_string(objectId);
        reason += " ";
        reason += operation == nullptr ? "operation" : operation;
        reason += " failed";
        if (result != 0) reason += " result=" + std::to_string(result);
        appendBackendReason(observer.snapshot, reason);
    } else if (observer.snapshot.coverageFailures == 9U) {
        appendBackendReason(observer.snapshot,
            "additional PipeWire coverage failures omitted from reason");
    }
}

void clientInfo(void* data, const pw_client_info* info) {
    auto* binding = static_cast<ClientBinding*>(data);
    if (binding == nullptr || binding->owner == nullptr || info == nullptr) return;
    auto found = binding->owner->snapshot.clients.find(binding->id);
    if (found == binding->owner->snapshot.clients.end()) return;
    updateClientProperties(found->second, info->props);
    if (found->second.pidStartAtDiscovery == 0U && found->second.securePid > 0) {
        found->second.pidStartAtDiscovery = currentStartTicks(found->second.securePid);
    }
}

const pw_client_events kClientEvents = [] {
    pw_client_events events{};
    events.version = PW_VERSION_CLIENT_EVENTS;
    events.info = clientInfo;
    events.permissions = nullptr;
    return events;
}();

void nodeInfo(void* data, const pw_node_info* info) {
    auto* binding = static_cast<NodeBinding*>(data);
    if (binding == nullptr || binding->owner == nullptr || info == nullptr) return;
    auto found = binding->owner->snapshot.nodes.find(binding->id);
    if (found == binding->owner->snapshot.nodes.end()) return;
    found->second.infoObserved = true;
    found->second.state = nodeState(info->state);
    updateNodeProperties(found->second, info->props);
}

const pw_node_events kNodeEvents = [] {
    pw_node_events events{};
    events.version = PW_VERSION_NODE_EVENTS;
    events.info = nodeInfo;
    events.param = nullptr;
    return events;
}();

void linkInfo(void* data, const pw_link_info* info) {
    auto* binding = static_cast<LinkBinding*>(data);
    if (binding == nullptr || binding->owner == nullptr || info == nullptr) return;
    auto found = binding->owner->snapshot.links.find(binding->id);
    if (found == binding->owner->snapshot.links.end()) return;
    found->second.infoObserved = true;
    found->second.outputNodeId = info->output_node_id;
    found->second.inputNodeId = info->input_node_id;
    found->second.state = linkState(info->state);
}

const pw_link_events kLinkEvents = [] {
    pw_link_events events{};
    events.version = PW_VERSION_LINK_EVENTS;
    events.info = linkInfo;
    return events;
}();

void coreDone(void* data, std::uint32_t id, int sequence) {
    auto* observer = static_cast<Observer*>(data);
    if (observer == nullptr) return;
    if (id == PW_ID_CORE && sequence == observer->syncSequence) observer->syncDone = true;
}

void coreError(void* data, std::uint32_t id, int sequence, int result, const char* message) {
    (void)id;
    (void)sequence;
    auto* observer = static_cast<Observer*>(data);
    if (observer == nullptr || result >= 0) return;
    observer->fatalError = true;
    appendBackendReason(observer->snapshot,
        message == nullptr ? "PipeWire core error" : std::string(message));
}

const pw_core_events kCoreEvents = [] {
    pw_core_events events{};
    events.version = PW_VERSION_CORE_EVENTS;
    events.done = coreDone;
    events.error = coreError;
    return events;
}();

void registryGlobal(void* data, std::uint32_t id, std::uint32_t permissions,
                    const char* type, std::uint32_t version, const spa_dict* props) {
    (void)permissions;
    auto* observer = static_cast<Observer*>(data);
    if (observer == nullptr || type == nullptr) return;
    ++observer->snapshot.globalsObserved;
    if (observer->snapshot.globalsObserved > observer->limits.maximumGlobals) {
        observer->snapshot.boundedOmission = true;
        ++observer->snapshot.boundedOmitted;
        return;
    }

    if (std::strcmp(type, PW_TYPE_INTERFACE_Client) == 0) {
        if (observer->snapshot.clients.size() >= observer->limits.maximumClients) {
            observer->snapshot.boundedOmission = true;
            ++observer->snapshot.boundedOmitted;
            return;
        }
        PipeWireClientRecord client;
        client.objectId = id;
        updateClientProperties(client, props);
        client.pidStartAtDiscovery = currentStartTicks(client.securePid);
        observer->snapshot.clients.emplace(id, std::move(client));
        observer->clientBindings.emplace_back();
        ClientBinding& binding = observer->clientBindings.back();
        binding.owner = observer;
        binding.id = id;
        const std::uint32_t bindVersion =
            std::min(version, static_cast<std::uint32_t>(PW_VERSION_CLIENT));
        binding.proxy = static_cast<pw_client*>(pw_registry_bind(observer->registry, id,
            PW_TYPE_INTERFACE_Client, bindVersion, 0U));
        if (binding.proxy == nullptr) {
            markCoverageFailure(*observer, "client", id, "bind", -1);
        } else {
            const int listenerResult = __extension__ pw_client_add_listener(
                binding.proxy, &binding.listener, &kClientEvents, &binding);
            if (listenerResult < 0) {
                markCoverageFailure(*observer, "client", id, "listener-registration", listenerResult);
            }
        }
        return;
    }

    if (std::strcmp(type, PW_TYPE_INTERFACE_Node) == 0) {
        if (observer->snapshot.nodes.size() >= observer->limits.maximumNodes) {
            observer->snapshot.boundedOmission = true;
            ++observer->snapshot.boundedOmitted;
            return;
        }
        PipeWireNodeRecord node;
        node.objectId = id;
        updateNodeProperties(node, props);
        node.pidStartAtDiscovery = currentStartTicks(node.securePid);
        observer->snapshot.nodes.emplace(id, std::move(node));
        observer->nodeBindings.emplace_back();
        NodeBinding& binding = observer->nodeBindings.back();
        binding.owner = observer;
        binding.id = id;
        const std::uint32_t bindVersion = std::min(version, static_cast<std::uint32_t>(PW_VERSION_NODE));
        binding.proxy = static_cast<pw_node*>(pw_registry_bind(observer->registry, id,
            PW_TYPE_INTERFACE_Node, bindVersion, 0U));
        if (binding.proxy == nullptr) {
            markCoverageFailure(*observer, "node", id, "bind", -1);
        } else {
            const int listenerResult = __extension__ pw_node_add_listener(
                binding.proxy, &binding.listener, &kNodeEvents, &binding);
            if (listenerResult < 0) {
                markCoverageFailure(*observer, "node", id, "listener-registration", listenerResult);
            }
        }
        return;
    }

    if (std::strcmp(type, PW_TYPE_INTERFACE_Link) == 0) {
        if (observer->snapshot.links.size() >= observer->limits.maximumLinks) {
            observer->snapshot.boundedOmission = true;
            ++observer->snapshot.boundedOmitted;
            return;
        }
        PipeWireLinkRecord link;
        link.objectId = id;
        link.objectSerial = parseU64(prop(props, PW_KEY_OBJECT_SERIAL));
        (void)parseObjectId(prop(props, PW_KEY_LINK_OUTPUT_NODE), link.outputNodeId);
        (void)parseObjectId(prop(props, PW_KEY_LINK_INPUT_NODE), link.inputNodeId);
        observer->snapshot.links.emplace(id, std::move(link));
        observer->linkBindings.emplace_back();
        LinkBinding& binding = observer->linkBindings.back();
        binding.owner = observer;
        binding.id = id;
        const std::uint32_t bindVersion = std::min(version, static_cast<std::uint32_t>(PW_VERSION_LINK));
        binding.proxy = static_cast<pw_link*>(pw_registry_bind(observer->registry, id,
            PW_TYPE_INTERFACE_Link, bindVersion, 0U));
        if (binding.proxy == nullptr) {
            markCoverageFailure(*observer, "link", id, "bind", -1);
        } else {
            const int listenerResult = __extension__ pw_link_add_listener(
                binding.proxy, &binding.listener, &kLinkEvents, &binding);
            if (listenerResult < 0) {
                markCoverageFailure(*observer, "link", id, "listener-registration", listenerResult);
            }
        }
    }
}

void registryRemove(void* data, std::uint32_t id) {
    auto* observer = static_cast<Observer*>(data);
    if (observer == nullptr) return;
    observer->snapshot.clients.erase(id);
    observer->snapshot.nodes.erase(id);
    observer->snapshot.links.erase(id);
}

const pw_registry_events kRegistryEvents = [] {
    pw_registry_events events{};
    events.version = PW_VERSION_REGISTRY_EVENTS;
    events.global = registryGlobal;
    events.global_remove = registryRemove;
    return events;
}();

void cleanup(Observer& observer) {
    for (auto& binding : observer.clientBindings) {
        if (binding.proxy != nullptr) pw_proxy_destroy(reinterpret_cast<pw_proxy*>(binding.proxy));
    }
    for (auto& binding : observer.nodeBindings) {
        if (binding.proxy != nullptr) pw_proxy_destroy(reinterpret_cast<pw_proxy*>(binding.proxy));
    }
    for (auto& binding : observer.linkBindings) {
        if (binding.proxy != nullptr) pw_proxy_destroy(reinterpret_cast<pw_proxy*>(binding.proxy));
    }
    if (observer.registry != nullptr) {
        pw_proxy_destroy(reinterpret_cast<pw_proxy*>(observer.registry));
    }
    if (observer.core != nullptr) pw_core_disconnect(observer.core);
    if (observer.context != nullptr) pw_context_destroy(observer.context);
    if (observer.loop != nullptr) pw_main_loop_destroy(observer.loop);
}

} // namespace

PipeWireGraphSnapshot observePipeWireGraph(const PipeWireGraphLimits& limits) {
    Observer observer;
    observer.limits = limits;
    static std::once_flag pipeWireInitialization;
    std::call_once(pipeWireInitialization, [] {
        int argc = 0;
        char** argv = nullptr;
        pw_init(&argc, &argv);
    });
    observer.loop = pw_main_loop_new(nullptr);
    if (observer.loop == nullptr) {
        observer.snapshot.backendReason = "unable to create PipeWire main loop";
        return observer.snapshot;
    }
    observer.context = pw_context_new(pw_main_loop_get_loop(observer.loop), nullptr, 0U);
    if (observer.context == nullptr) {
        observer.snapshot.backendReason = "unable to create PipeWire context";
        cleanup(observer);
        return observer.snapshot;
    }
    observer.core = pw_context_connect(observer.context, nullptr, 0U);
    if (observer.core == nullptr) {
        observer.snapshot.backendReason = "local PipeWire session is unavailable or not accessible";
        cleanup(observer);
        return observer.snapshot;
    }
    observer.snapshot.backendAvailable = true;
    const int coreListenerResult = __extension__ pw_core_add_listener(
        observer.core, &observer.coreListener, &kCoreEvents, &observer);
    if (coreListenerResult < 0) {
        markCoverageFailure(observer, "core", PW_ID_CORE, "listener-registration", coreListenerResult);
        cleanup(observer);
        return observer.snapshot;
    }
    observer.registry = pw_core_get_registry(observer.core, PW_VERSION_REGISTRY, 0U);
    if (observer.registry == nullptr) {
        observer.snapshot.backendReason = "PipeWire registry is unavailable";
        cleanup(observer);
        return observer.snapshot;
    }
    const int registryListenerResult = __extension__ pw_registry_add_listener(
        observer.registry, &observer.registryListener, &kRegistryEvents, &observer);
    if (registryListenerResult < 0) {
        markCoverageFailure(observer, "registry", 0U, "listener-registration",
                            registryListenerResult);
        cleanup(observer);
        return observer.snapshot;
    }
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(std::max(limits.timeoutMilliseconds, 1));
    auto waitForSync = [&observer, &deadline]() {
        while (!observer.syncDone && !observer.fatalError &&
               std::chrono::steady_clock::now() < deadline) {
            const int result = __extension__ pw_loop_iterate(pw_main_loop_get_loop(observer.loop), 25);
            if (result < 0 && result != -EINTR) {
                appendBackendReason(observer.snapshot, "PipeWire loop iteration failed");
                observer.fatalError = true;
                break;
            }
        }
        return observer.syncDone && !observer.fatalError;
    };

    // First roundtrip marks the end of the registry's initial global burst. Bind requests
    // issued from global callbacks can themselves generate node/link info events, so a
    // second roundtrip is required before the snapshot is treated as complete.
    observer.syncDone = false;
    observer.syncSequence = __extension__ pw_core_sync(observer.core, PW_ID_CORE, 0);
    const bool registrySynced = observer.syncSequence >= 0 && waitForSync();
    bool bindingsSynced = false;
    if (registrySynced && std::chrono::steady_clock::now() < deadline) {
        observer.syncDone = false;
        observer.syncSequence = __extension__ pw_core_sync(observer.core, PW_ID_CORE, observer.syncSequence);
        bindingsSynced = observer.syncSequence >= 0 && waitForSync();
    }
    const bool synchronizationComplete = registrySynced && bindingsSynced && !observer.fatalError;
    observer.snapshot.initialSyncComplete = synchronizationComplete &&
        observer.snapshot.coverageFailures == 0U;
    if (!synchronizationComplete && !observer.fatalError) {
        observer.snapshot.timedOut = true;
        appendBackendReason(observer.snapshot,
            "PipeWire graph snapshot timed out before registry/binding sync completed");
    } else if (synchronizationComplete && observer.snapshot.coverageFailures != 0U) {
        if (observer.snapshot.backendReason.empty()) {
            observer.snapshot.backendReason = "PipeWire graph synchronization completed but one or more object binds/listeners failed; graph coverage is incomplete";
        }
    } else if (observer.snapshot.initialSyncComplete && observer.snapshot.backendReason.empty()) {
        observer.snapshot.backendReason = "native PipeWire graph snapshot complete after registry and binding sync";
    }

    for (auto& [id, client] : observer.snapshot.clients) {
        (void)id;
        client.pidStartAfterSync = currentStartTicks(client.securePid);
    }
    for (auto& [id, node] : observer.snapshot.nodes) {
        (void)id;
        if (node.clientId != 0U) {
            const auto client = observer.snapshot.clients.find(node.clientId);
            if (client != observer.snapshot.clients.end()) {
                if (node.applicationPid <= 0) node.applicationPid = client->second.applicationPid;
                if (node.securePid <= 0) node.securePid = client->second.securePid;
                if (node.secureUid <= 0) node.secureUid = client->second.secureUid;
                if (node.securityLabel.empty()) node.securityLabel = client->second.securityLabel;
                if (node.pidStartAtDiscovery == 0U) {
                    node.pidStartAtDiscovery = client->second.pidStartAtDiscovery;
                }
                if (node.applicationName.empty()) node.applicationName = client->second.applicationName;
                if (node.applicationId.empty()) node.applicationId = client->second.applicationId;
                if (node.processBinary.empty()) node.processBinary = client->second.processBinary;
            }
        }
        node.pidStartAfterSync = currentStartTicks(node.securePid);
        if (node.pidStartAtDiscovery == 0U && node.clientId != 0U) {
            const auto client = observer.snapshot.clients.find(node.clientId);
            if (client != observer.snapshot.clients.end()) {
                node.pidStartAtDiscovery = client->second.pidStartAtDiscovery;
                if (node.pidStartAfterSync == 0U) node.pidStartAfterSync = client->second.pidStartAfterSync;
            }
        }
    }
    cleanup(observer);
    return observer.snapshot;
}

 } // namespace rescue

#else

namespace rescue {

PipeWireGraphSnapshot observePipeWireGraph(const PipeWireGraphLimits& limits) {
    (void)limits;
    PipeWireGraphSnapshot snapshot;
    snapshot.backendAvailable = false;
    snapshot.initialSyncComplete = false;
    snapshot.timedOut = false;
    snapshot.backendReason =
        "PipeWire development interface unavailable at build time; "
        "sensor-principal observer disabled and coverage unavailable";
    return snapshot;
}

} // namespace rescue

#endif
