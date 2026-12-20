#include <mainchainrpc.h>

#include <algorithm>

#include <chainparamsbase.h>
#include <util/system.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <rpc/request.h>

#include <support/events.h>

#include <rpc/client.h>

#include <event2/buffer.h>
#include <event2/keyvalq_struct.h>

#include <atomic>
#include <mutex>

/** SEQUENTIA: parent-chain RPC call counters (mainchainrpc.h). Deliberately a
 *  plain std::atomic / std::mutex pair rather than the annotated Mutex: this is
 *  a leaf counter incremented from every caller of CallMainChainRPC, including
 *  block validation with cs_main held, and it must never participate in the
 *  node's lock-order graph. */
static std::atomic<uint64_t> g_mainchain_rpc_calls{0};
static std::mutex g_mainchain_rpc_bymethod_mutex;
static std::map<std::string, uint64_t> g_mainchain_rpc_bymethod;

uint64_t GetMainchainRPCCallCount()
{
    return g_mainchain_rpc_calls.load(std::memory_order_relaxed);
}

std::map<std::string, uint64_t> GetMainchainRPCCallCountsByMethod()
{
    std::lock_guard<std::mutex> lock(g_mainchain_rpc_bymethod_mutex);
    return g_mainchain_rpc_bymethod;
}

/** Reply structure for request_done to fill in */
struct HTTPReply
{
    HTTPReply(): status(0), error(-1) {}

    int status;
    int error;
    std::string body;
    //! Set when the exchange has a deadline: the deadline's timer keeps the
    //! event loop running, so the reply ends the loop itself.
    struct event_base* base{nullptr};
};

const char *http_errorstring(int code)
{
    switch(code) {
#if LIBEVENT_VERSION_NUMBER >= 0x02010300
    case EVREQ_HTTP_TIMEOUT:
        return "timeout reached";
    case EVREQ_HTTP_EOF:
        return "EOF reached";
    case EVREQ_HTTP_INVALID_HEADER:
        return "error while reading header, or invalid header";
    case EVREQ_HTTP_BUFFER_ERROR:
        return "error encountered while reading or writing";
    case EVREQ_HTTP_REQUEST_CANCEL:
        return "request was canceled";
    case EVREQ_HTTP_DATA_TOO_LONG:
        return "response body is larger than allowed";
#endif
    default:
        return "unknown";
    }
}

static void http_request_done(struct evhttp_request *req, void *ctx)
{
    HTTPReply *reply = static_cast<HTTPReply*>(ctx);
    if (reply->base) event_base_loopbreak(reply->base);

    if (req == NULL) {
        /* If req is NULL, it means an error occurred while connecting: the
         * error code will have been passed to http_error_cb.
         */
        reply->status = 0;
        return;
    }

    reply->status = evhttp_request_get_response_code(req);

    struct evbuffer *buf = evhttp_request_get_input_buffer(req);
    if (buf)
    {
        size_t size = evbuffer_get_length(buf);
        const char *data = (const char*)evbuffer_pullup(buf, size);
        if (data)
            reply->body = std::string(data, size);
        evbuffer_drain(buf, size);
    }
}

#if LIBEVENT_VERSION_NUMBER >= 0x02010300
static void http_error_cb(enum evhttp_request_error err, void *ctx)
{
    HTTPReply *reply = static_cast<HTTPReply*>(ctx);
    reply->error = err;
}
#endif

//! POST one already-serialized JSON-RPC body and return the parsed reply.
//!
//! Split out so that the single-call and batch paths share one piece of
//! transport, authentication and error handling. Two copies of this would drift
//! the first time somebody fixed a bug in one of them.
//! `max_body_bytes`, when not 0, bounds the reply as it is read: a longer one
//! is abandoned and throws MainchainReplyTooLarge.
static UniValue MainChainHttpJson(const std::string& strRequest, int64_t deadline_ms = 0, size_t max_body_bytes = 0)
{
    std::string host = gArgs.GetArg("-mainchainrpchost", DEFAULT_RPCCONNECT);
    int port = gArgs.GetIntArg("-mainchainrpcport", BaseParams().MainchainRPCPort());

    // Obtain event base
    raii_event_base base = obtain_event_base();

    // Synchronously look up hostname
    raii_evhttp_connection evcon = obtain_evhttp_connection_base(base.get(), host, port);
    // Never 0: libevent reads that as "use my own defaults", not "no timeout".
    const int64_t timeout_s = std::clamp<int64_t>(gArgs.GetIntArg("-mainchainrpctimeout", DEFAULT_MAINCHAIN_RPC_TIMEOUT),
                                                  1, MAX_MAINCHAIN_RPC_TIMEOUT);
    // A positive deadline bounds the whole exchange, not just each idle wait:
    // the connection's timeout covers one idle read or write, so it is set to
    // the effective deadline too, and the event loop itself stops at that
    // deadline (a reply still incomplete then counts as none). Bounded by
    // -mainchainrpctimeout so a larger caller timeout never exceeds the node
    // timeout.
    const bool deadline = deadline_ms > 0;
    const int64_t effective_ms = deadline ? std::min<int64_t>(deadline_ms, timeout_s * 1000) : 0;
    if (deadline) {
        struct timeval tv;
        tv.tv_sec = effective_ms / 1000;
        tv.tv_usec = (effective_ms % 1000) * 1000;
        evhttp_connection_set_timeout_tv(evcon.get(), &tv);
    } else {
        // Never 0: libevent reads that as "use my own defaults", not "no timeout".
        evhttp_connection_set_timeout(evcon.get(), timeout_s);
    }
    if (max_body_bytes > 0) evhttp_connection_set_max_body_size(evcon.get(), max_body_bytes);

    HTTPReply response;
    if (deadline) response.base = base.get();
    raii_evhttp_request req = obtain_evhttp_request(http_request_done, (void*)&response);
    if (req == NULL)
        throw std::runtime_error("create http request failed");
#if LIBEVENT_VERSION_NUMBER >= 0x02010300
    evhttp_request_set_error_cb(req.get(), http_error_cb);
#endif

    // Get credentials
    std::string strRPCUserColonPass;
    if (gArgs.GetArg("-mainchainrpcpassword", "") == "") {
        // Try fall back to cookie-based authentication if no password is provided
        if (!GetMainchainAuthCookie(&strRPCUserColonPass)) {
            throw std::runtime_error(strprintf(
                _("Could not locate mainchain RPC credentials. No authentication cookie could be found, and no mainchainrpcpassword is set in the configuration file (%s)").translated,
                    gArgs.GetArg("-conf", BITCOIN_CONF_FILENAME).c_str()));
        }
    } else {
        strRPCUserColonPass = gArgs.GetArg("-mainchainrpcuser", "") + ":" + gArgs.GetArg("-mainchainrpcpassword", "");
    }

    struct evkeyvalq* output_headers = evhttp_request_get_output_headers(req.get());
    assert(output_headers);
    evhttp_add_header(output_headers, "Host", host.c_str());
    evhttp_add_header(output_headers, "Connection", "close");
    evhttp_add_header(output_headers, "Authorization", (std::string("Basic ") + EncodeBase64(strRPCUserColonPass)).c_str());

    // Attach request data
    struct evbuffer* output_buffer = evhttp_request_get_output_buffer(req.get());
    assert(output_buffer);
    evbuffer_add(output_buffer, strRequest.data(), strRequest.size());

    int r = evhttp_make_request(evcon.get(), req.get(), EVHTTP_REQ_POST, "/");
    req.release(); // ownership moved to evcon in above call
    if (r != 0) {
        throw CConnectionFailed("send http request failed");
    }

    if (deadline) {
        // Requests still pending at the deadline are freed with the
        // connection below, without their callback, so `response` stays as
        // it was: status 0, which is read as no connection.
        struct timeval tv;
        tv.tv_sec = effective_ms / 1000;
        tv.tv_usec = (effective_ms % 1000) * 1000;
        event_base_loopexit(base.get(), &tv);
    }
    event_base_dispatch(base.get());

#if LIBEVENT_VERSION_NUMBER >= 0x02010300
    if (response.status == 0 && response.error == EVREQ_HTTP_DATA_TOO_LONG) {
        throw MainchainReplyTooLarge(strprintf("the reply is longer than %u bytes", (unsigned)max_body_bytes));
    }
#endif
    if (max_body_bytes > 0 && response.body.size() > max_body_bytes) {
        throw MainchainReplyTooLarge(strprintf("the reply is longer than %u bytes", (unsigned)max_body_bytes));
    }
    if (response.status == 0)
        throw CConnectionFailed(strprintf("couldn't connect to server: %s (code %d)\n(make sure server is running and you are connecting to the correct RPC port)", http_errorstring(response.error), response.error));
    else if (response.status == HTTP_UNAUTHORIZED)
        throw std::runtime_error("incorrect mainchainrpcuser or mainchainrpcpassword (authorization failed)");
    else if (response.status >= 400 && response.status != HTTP_BAD_REQUEST && response.status != HTTP_NOT_FOUND && response.status != HTTP_INTERNAL_SERVER_ERROR)
        throw std::runtime_error(strprintf("server returned HTTP error %d", response.status));
    else if (response.body.empty())
        throw std::runtime_error("no response from server");

    // Parse reply. NOT forced to an object here: a batch reply is an array,
    // and the callers below check the shape they each expect.
    UniValue valReply(UniValue::VSTR);
    if (!valReply.read(response.body))
        throw std::runtime_error("couldn't parse reply from server");
    return valReply;
}

UniValue CallMainChainRPC(const std::string& strMethod, const UniValue& params, size_t max_reply_bytes)
{
    // Count at entry, before anything can throw: a call that fails still cost a
    // connection attempt to the parent daemon, and the point of the counter is
    // to measure the load this node puts on that daemon.
    g_mainchain_rpc_calls.fetch_add(1, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lock(g_mainchain_rpc_bymethod_mutex);
        ++g_mainchain_rpc_bymethod[strMethod];
    }

    const UniValue valReply = MainChainHttpJson(JSONRPCRequestObj(strMethod, params, 1).write() + "\n", 0, max_reply_bytes);
    const UniValue& reply = valReply.get_obj();
    if (reply.empty())
        throw std::runtime_error("expected reply to have result, error and id properties");

    return reply;
}

std::vector<UniValue> CallMainChainRPCBatch(const std::string& strMethod,
                                            const std::vector<UniValue>& params_list)
{
    if (params_list.empty()) return {};

    // Counted as what it is: N calls the daemon has to answer. They cost one
    // connection between them rather than N, which is the whole point, but the
    // daemon still does N lookups and the counter is about ITS load.
    g_mainchain_rpc_calls.fetch_add(params_list.size(), std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lock(g_mainchain_rpc_bymethod_mutex);
        g_mainchain_rpc_bymethod[strMethod] += params_list.size();
    }

    UniValue batch(UniValue::VARR);
    for (size_t i = 0; i < params_list.size(); ++i) {
        batch.push_back(JSONRPCRequestObj(strMethod, params_list[i], (int)i));
    }

    return MatchBatchReplies(MainChainHttpJson(batch.write() + "\n"), params_list.size(), strMethod);
}

std::vector<UniValue> CallMainChainRPCCalls(const std::vector<std::pair<std::string, UniValue>>& calls,
                                            int64_t deadline_ms)
{
    if (calls.empty()) return {};
    g_mainchain_rpc_calls.fetch_add(calls.size(), std::memory_order_relaxed);
    UniValue batch(UniValue::VARR);
    {
        std::lock_guard<std::mutex> lock(g_mainchain_rpc_bymethod_mutex);
        for (size_t i = 0; i < calls.size(); ++i) {
            ++g_mainchain_rpc_bymethod[calls[i].first];
            batch.push_back(JSONRPCRequestObj(calls[i].first, calls[i].second, (int)i));
        }
    }
    return MatchBatchReplies(MainChainHttpJson(batch.write() + "\n", deadline_ms), calls.size(), "calls");
}

std::vector<UniValue> MatchBatchReplies(const UniValue& valReply, size_t expected,
                                        const std::string& strMethod)
{
    if (!valReply.isArray() || valReply.size() != expected) {
        throw std::runtime_error(strprintf(
            "batched %s: expected an array of %u replies, got %s of %u",
            strMethod, (unsigned)expected,
            uvTypeName(valReply.type()), (unsigned)valReply.size()));
    }

    // Match by id, never by position. A JSON-RPC batch reply may come back in
    // any order, and pairing an answer with the wrong question here would mean
    // judging one anchor by another anchor's verdict -- and then invalidating
    // a block on the strength of it.
    std::vector<UniValue> out(expected);
    std::vector<bool> filled(expected, false);
    for (size_t i = 0; i < valReply.size(); ++i) {
        const UniValue& r = valReply[i];
        if (!r.isObject()) throw std::runtime_error(strprintf("batched %s: reply %u is not an object", strMethod, (unsigned)i));
        const UniValue& id = find_value(r, "id");
        if (!id.isNum()) throw std::runtime_error(strprintf("batched %s: reply %u has no numeric id", strMethod, (unsigned)i));
        const int64_t idx = id.get_int64();
        if (idx < 0 || (size_t)idx >= expected || filled[idx]) {
            throw std::runtime_error(strprintf("batched %s: reply id %d is out of range or repeated", strMethod, (int)idx));
        }
        out[idx] = r;
        filled[idx] = true;
    }
    return out;
}

bool IsConfirmedBitcoinBlock(const uint256& hash, const int nMinConfirmationDepth, const int nbTxs)
{
    LogPrintf("Checking for confirmed bitcoin block with hash %s, mindepth %d, nbtxs %d\n", hash.ToString().c_str(), nMinConfirmationDepth, nbTxs);
    try {
        UniValue params(UniValue::VARR);
        params.push_back(hash.GetHex());
        UniValue reply = CallMainChainRPC("getblockheader", params);
        UniValue errval = find_value(reply, "error");
        if (!errval.isNull()) {
            LogPrintf("WARNING: Got error reply from bitcoind getblockheader: %s\n", errval.write());
            return false;
        }
        UniValue result = find_value(reply, "result");
        if (!result.isObject()) {
            LogPrintf("ERROR: bitcoind getblockheader result was malformed (not object): %s\n", result.write());
            return false;
        }

        UniValue confirmations = find_value(result.get_obj(), "confirmations");
        if (!confirmations.isNum() || confirmations.get_int64() < nMinConfirmationDepth) {
            LogPrintf("Insufficient confirmations (got %s, need at least %d).\n", confirmations.write(), nMinConfirmationDepth);
            return false;
        }

        // Only perform extra test if nbTxs has been provided (non-zero).
        if (nbTxs != 0) {
            UniValue nTx = find_value(result.get_obj(), "nTx");
            if (!nTx.isNum() || nTx.get_int64() != nbTxs) {
                LogPrintf("ERROR: Invalid number of transactions in merkle block for %s (got %s, need exactly %d)\n",
                        hash.GetHex(), nTx.write(), nbTxs);
                return false;
            }
        }
    } catch (CConnectionFailed&) {
        LogPrintf("WARNING: Lost connection to mainchain daemon RPC; will retry.\n");
        return false;
    } catch (...) {
        LogPrintf("WARNING: Failure connecting to mainchain daemon RPC; will retry.\n");
        return false;
    }
    return true;
}
