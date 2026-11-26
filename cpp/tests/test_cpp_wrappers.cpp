/**
 * @file test_cpp_wrappers.cpp
 * @brief Comprehensive C++17+ test suite covering all x3t header-only RAII wrappers:
 *        RingBuffer, MemPool, SpscQueue, Thread/TlsKey/ThreadPool, Endpoint,
 *        UdpTransport, TcpTransport, ShmTransport, RxBatch/RxLease, and custom VTables.
 */

#include "x3t_cpp.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_WIN32)
#  include <process.h>
static uint32_t current_pid() noexcept {
    return static_cast<uint32_t>(_getpid());
}
#else
#  include <unistd.h>
static uint32_t current_pid() noexcept {
    return static_cast<uint32_t>(getpid());
}
#endif

namespace {

int g_failures = 0;

void check_failed(const char* expr, const char* file, int line) {
    std::fprintf(stderr, "[FAIL] %s:%d: assertion failed: %s\n", file, line, expr);
    ++g_failures;
}

#define CHECK(cond)                                         \
    do {                                                    \
        if (!(cond)) {                                      \
            check_failed(#cond, __FILE__, __LINE__);        \
            return;                                         \
        }                                                   \
    } while (false)

/* ========================================================================= */
/* 1. x3t::RingBuffer                                                        */
/* ========================================================================= */

void test_ring_buffer() {
    std::printf("Running test_ring_buffer...\n");

    /* Dynamic allocation, wrap-around, peek, advance_read */
    auto rb = x3t::RingBuffer::create(32u);
    CHECK(rb.valid());
    CHECK(static_cast<bool>(rb));
    CHECK(rb.capacity() == 32u);
    CHECK(rb.empty());
    CHECK(!rb.full());
    CHECK(rb.available_read() == 0u);
    CHECK(rb.available_write() == 32u);

    const char part1[] = "0123456789ABCDEF01234567"; /* 24 bytes */
    CHECK(rb.write(part1, 24u) == 24u);
    CHECK(rb.available_read() == 24u);
    CHECK(rb.available_write() == 8u);

    char out[32]{};
    CHECK(rb.peek(out, 8u) == 8u);
    CHECK(std::memcmp(out, "01234567", 8u) == 0);
    CHECK(rb.available_read() == 24u);

    CHECK(rb.advance_read(16u) == 16u);
    CHECK(rb.available_read() == 8u);
    CHECK(rb.available_write() == 24u);

    /* Write 20 bytes -> forces wrap-around across end of 32-byte buffer */
    const char part2[] = "abcdefghijklmnopqrst";
    CHECK(rb.write(part2, 20u) == 20u);
    CHECK(rb.available_read() == 28u);

    /* Structured-binding read_slices across wrap boundary */
    const auto [s1, s2] = rb.read_slices();
    CHECK(s1.data != nullptr);
    CHECK(s2.data != nullptr);
    CHECK(s1.size + s2.size == 28u);

    std::string combined;
    combined.append(reinterpret_cast<const char*>(s1.data), s1.size);
    combined.append(reinterpret_cast<const char*>(s2.data), s2.size);
    CHECK(combined == "01234567abcdefghijklmnopqrst");

    /* Read all wrapped bytes */
    char full_out[32]{};
    CHECK(rb.read(full_out, 28u) == 28u);
    CHECK(std::memcmp(full_out, "01234567abcdefghijklmnopqrst", 28u) == 0);
    CHECK(rb.empty());

    /* Zero-copy write_ptr / commit_write & read_ptr / commit_read */
    size_t contig = 0u;
    uint8_t* wptr = rb.write_ptr(contig);
    CHECK(wptr != nullptr && contig >= 4u);
    std::memcpy(wptr, "WXYZ", 4u);
    rb.commit_write(4u);

    size_t rcontig = 0u;
    const uint8_t* rptr = rb.read_ptr(rcontig);
    CHECK(rptr != nullptr && rcontig >= 4u);
    CHECK(std::memcmp(rptr, "WXYZ", 4u) == 0);
    rb.commit_read(4u);
    CHECK(rb.empty());

    /* Typed push<T> / pop<T> */
    struct Record {
        uint32_t id;
        int32_t  delta;
    };
    static_assert(sizeof(Record) == 8u);

    rb.reset();
    CHECK(rb.available_write_elems<Record>() == 4u);
    CHECK(rb.push(Record{10u, -5}));
    CHECK(rb.push(Record{20u, 15}));
    CHECK(rb.available_read_elems<Record>() == 2u);

    auto rec1 = rb.pop<Record>();
    CHECK(rec1.has_value() && rec1->id == 10u && rec1->delta == -5);
    auto rec2 = rb.pop<Record>();
    CHECK(rec2.has_value() && rec2->id == 20u && rec2->delta == 15);
    CHECK(!rb.pop<Record>().has_value());

    /* Static formatting */
    constexpr size_t kStaticBytes = x3t::RingBuffer::calc_static_size(64u);
    static_assert(kStaticBytes >= sizeof(x3t_rb_t) + 64u);
    alignas(x3t_rb_t) std::byte static_mem[kStaticBytes]{};
    auto srb = x3t::RingBuffer::create_static(static_mem, sizeof(static_mem));
    CHECK(srb.valid());
    CHECK(srb.capacity() == 64u);
    CHECK(srb.push<uint64_t>(0x1122334455667788ULL));
    auto val = srb.pop<uint64_t>();
    CHECK(val.has_value() && *val == 0x1122334455667788ULL);

    /* Move semantics */
    x3t::RingBuffer moved(std::move(rb));
    CHECK(moved.valid());
    CHECK(!rb.valid());
    CHECK(moved.capacity() == 32u);

    x3t::RingBuffer assigned;
    assigned = std::move(moved);
    CHECK(assigned.valid());
    CHECK(!moved.valid());
    CHECK(assigned.capacity() == 32u);

    std::printf("  [PASS] test_ring_buffer\n");
}

/* ========================================================================= */
/* 2. x3t::MemPool                                                           */
/* ========================================================================= */

struct NonTrivialObj {
    static inline int constructed = 0;
    static inline int destroyed = 0;

    int         id = 0;
    std::string tag;

    NonTrivialObj(int i, std::string t) : id(i), tag(std::move(t)) {
        ++constructed;
    }

    ~NonTrivialObj() {
        ++destroyed;
    }
};

void test_mempool() {
    std::printf("Running test_mempool...\n");

    NonTrivialObj::constructed = 0;
    NonTrivialObj::destroyed = 0;

    /* Dynamic pool + alloc_unique + make_unique<NonTrivialObj> */
    auto pool = x3t::MemPool::create(sizeof(NonTrivialObj), 4u, X3T_MEMPOOL_CACHE_ALIGNED);
    CHECK(pool.valid());
    CHECK(pool.capacity() == 4u);
    CHECK(pool.available() == 4u);
    CHECK(pool.chunk_size() >= sizeof(NonTrivialObj));

    {
        auto raw = pool.alloc_unique();
        CHECK(raw != nullptr);
        CHECK(pool.owns(raw.get()));
        CHECK(pool.available() == 3u);

        auto obj1 = pool.make_unique<NonTrivialObj>(101, "alpha");
        auto obj2 = pool.make_unique<NonTrivialObj>(202, "beta");
        auto obj3 = pool.make_unique<NonTrivialObj>(303, "gamma");
        CHECK(obj1 && obj2 && obj3);
        CHECK(obj1->id == 101 && obj1->tag == "alpha");
        CHECK(obj2->id == 202 && obj2->tag == "beta");
        CHECK(obj3->id == 303 && obj3->tag == "gamma");
        CHECK(NonTrivialObj::constructed == 3);
        CHECK(NonTrivialObj::destroyed == 0);
        CHECK(pool.available() == 0u);

        /* Pool exhaustion returns empty smart pointers without throwing */
        auto extra_raw = pool.alloc_unique();
        auto extra_obj = pool.make_unique<NonTrivialObj>(404, "delta");
        CHECK(!extra_raw);
        CHECK(!extra_obj);
        CHECK(NonTrivialObj::constructed == 3);

        /* Moving the parent MemPool must keep live smart pointers valid */
        x3t::MemPool moved_pool = std::move(pool);
        CHECK(!pool.valid());
        CHECK(moved_pool.valid());
        CHECK(moved_pool.owns(obj1.get()));

        obj1.reset();
        CHECK(NonTrivialObj::destroyed == 1);
        CHECK(moved_pool.available() == 1u);

        /* Restore pool variable for post-scope verification */
        pool = std::move(moved_pool);
    }

    CHECK(NonTrivialObj::constructed == 3);
    CHECK(NonTrivialObj::destroyed == 3);
    CHECK(pool.available() == 4u);

    /* Static memory pool (zero heap) */
    const size_t req_bytes = x3t::MemPool::calc_static_size(128u, 8u, X3T_MEMPOOL_CACHE_ALIGNED);
    CHECK(req_bytes > 0u);
    std::vector<std::byte> backing(req_bytes + 64u);
    uintptr_t addr = reinterpret_cast<uintptr_t>(backing.data());
    uintptr_t aligned = (addr + 63u) & ~static_cast<uintptr_t>(63u);
    void* aligned_ptr = reinterpret_cast<void*>(aligned);

    auto static_pool = x3t::MemPool::create_static(aligned_ptr, req_bytes, 128u, X3T_MEMPOOL_CACHE_ALIGNED);
    CHECK(static_pool.valid());
    CHECK(static_pool.capacity() == 8u);
    {
        auto p = static_pool.alloc_unique();
        CHECK(p != nullptr);
        CHECK(static_pool.owns(p.get()));
        CHECK(static_pool.available() == 7u);
    }
    CHECK(static_pool.available() == 8u);

    std::printf("  [PASS] test_mempool\n");
}

/* ========================================================================= */
/* 3. x3t::SpscQueue<T>                                                      */
/* ========================================================================= */

void test_spsc_queue() {
    std::printf("Running test_spsc_queue...\n");

    struct WorkItem {
        uint64_t seq;
    };

    /* Single & batch push/pop on dynamic queue */
    auto q = x3t::SpscQueue<WorkItem>::create(16u);
    CHECK(q.valid());
    CHECK(q.capacity() == 16u);
    CHECK(q.empty());
    CHECK(!q.full());

    std::array<WorkItem, 16> items{};
    std::array<WorkItem*, 16> ptrs{};
    for (size_t i = 0u; i < items.size(); ++i) {
        items[i].seq = static_cast<uint64_t>(i + 1u);
        ptrs[i] = &items[i];
    }

    CHECK(q.push(ptrs[0]));
    CHECK(q.count() == 1u);
    CHECK(q.push_batch(&ptrs[1], 15u) == 15u);
    CHECK(q.full());
    CHECK(!q.push(ptrs[0]));

    auto first = q.pop();
    CHECK(first.has_value() && *first == ptrs[0] && (*first)->seq == 1u);

    std::array<WorkItem*, 16> out{};
    CHECK(q.pop_batch(out.data(), 16u) == 15u);
    for (size_t i = 0u; i < 15u; ++i) {
        CHECK(out[i] == ptrs[i + 1u]);
    }
    CHECK(q.empty());

    /* Static queue */
    constexpr size_t kStaticCap = 8u;
    constexpr size_t kStaticSize = x3t::SpscQueue<int>::calc_static_size(kStaticCap) + 64u;
    alignas(64) std::byte static_buf[kStaticSize]{};
    auto sq = x3t::SpscQueue<int>::create_static(static_buf, sizeof(static_buf));
    CHECK(sq.valid());
    int a = 42, b = 99;
    CHECK(sq.push(&a));
    CHECK(sq.push(&b));
    int* out_p = nullptr;
    CHECK(sq.pop(out_p) && out_p == &a);
    CHECK(sq.pop(out_p) && out_p == &b);
    CHECK(!sq.pop(out_p));

    /* Cross-thread producer/consumer using x3t::Thread::spawn */
    static constexpr size_t kTotalItems = 10000u;
    auto mt_q = x3t::SpscQueue<WorkItem>::create(256u);
    CHECK(mt_q.valid());

    std::vector<WorkItem> prod_items(kTotalItems);
    for (size_t i = 0u; i < kTotalItems; ++i) {
        prod_items[i].seq = static_cast<uint64_t>(i + 1u);
    }

    uint64_t consumer_sum = 0u;
    bool order_ok = true;

    auto consumer = x3t::Thread::spawn([&mt_q, &consumer_sum, &order_ok]() {
        uint64_t expected = 1u;
        size_t received = 0u;
        WorkItem* batch[32]{};
        while (received < kTotalItems) {
            const size_t n = mt_q.pop_batch(batch, 32u);
            if (n == 0u) {
                x3t::Thread::yield();
                continue;
            }
            for (size_t i = 0u; i < n; ++i) {
                if (batch[i]->seq != expected) {
                    order_ok = false;
                }
                consumer_sum += batch[i]->seq;
                ++expected;
            }
            received += n;
        }
    });
    CHECK(consumer.valid());

    size_t sent = 0u;
    while (sent < kTotalItems) {
        WorkItem* batch[32]{};
        const size_t rem = kTotalItems - sent;
        const size_t chunk = (rem < 32u) ? rem : 32u;
        for (size_t i = 0u; i < chunk; ++i) {
            batch[i] = &prod_items[sent + i];
        }
        const size_t n = mt_q.push_batch(batch, chunk);
        if (n == 0u) {
            x3t::Thread::yield();
        } else {
            sent += n;
        }
    }

    CHECK(consumer.join());
    CHECK(order_ok);
    const uint64_t expected_sum = (static_cast<uint64_t>(kTotalItems) * (kTotalItems + 1u)) / 2u;
    CHECK(consumer_sum == expected_sum);

    std::printf("  [PASS] test_spsc_queue\n");
}

/* ========================================================================= */
/* 4. x3t::Thread, x3t::TlsKey<T>, x3t::ThreadPool                           */
/* ========================================================================= */

void raw_task_increment(void* arg) {
    auto* counter = static_cast<std::atomic<int>*>(arg);
    counter->fetch_add(1, std::memory_order_relaxed);
}

void test_threads_tls_pool() {
    std::printf("Running test_threads_tls_pool...\n");

    CHECK(x3t::Thread::hardware_concurrency() >= 1u);
    const uint64_t main_tid = x3t::Thread::current_id();
    CHECK(main_tid != 0u);

    /* RAII join-on-destroy with move-only lambda capture */
    std::atomic<int> flag{0};
    {
        auto payload = std::make_unique<int>(777);
        auto t = x3t::Thread::spawn([&flag, p = std::move(payload)]() {
            x3t::Thread::sleep_ms(10u);
            flag.store(*p, std::memory_order_release);
        });
        CHECK(t.valid());
        CHECK(t.joinable());
        CHECK(t.id() != 0u);
        (void)t.set_affinity(0u);
        /* Scope exits without explicit join(); destructor must join cleanly */
    }
    CHECK(flag.load(std::memory_order_acquire) == 777);

    /* Explicit idempotent join */
    std::atomic<bool> ran{false};
    auto t2 = x3t::Thread::spawn([&ran]() { ran.store(true, std::memory_order_release); });
    CHECK(t2.valid());
    CHECK(t2.join());
    CHECK(!t2.joinable());
    CHECK(t2.join()); /* idempotent */
    CHECK(ran.load(std::memory_order_acquire));

    /* TlsKey<T> per-thread isolation */
    auto tls = x3t::TlsKey<int>::create();
    CHECK(tls.valid());
    int main_val = 111;
    CHECK(tls.set(&main_val));
    CHECK(tls.get() == &main_val);

    std::atomic<bool> worker_tls_ok{false};
    auto tls_worker = x3t::Thread::spawn([&tls, &worker_tls_ok]() {
        int worker_val = 222;
        if (tls.get() == nullptr && tls.set(&worker_val) && tls.get() == &worker_val) {
            worker_tls_ok.store(true, std::memory_order_release);
        }
    });
    CHECK(tls_worker.join());
    CHECK(worker_tls_ok.load(std::memory_order_acquire));
    CHECK(tls.get() == &main_val); /* Main thread's TLS slot untouched */

    /* ThreadPool: lambda submit + raw C submit + wait_idle + RAII destroy */
    auto pool = x3t::ThreadPool::create(2u, 128u, 0u);
    CHECK(pool.valid());
    CHECK(pool.worker_count() == 2u);

    std::atomic<int> sum{0};
    for (int i = 1; i <= 50; ++i) {
        CHECK(pool.submit([&sum, i]() {
            sum.fetch_add(i, std::memory_order_relaxed);
        }));
    }
    for (int i = 0; i < 10; ++i) {
        CHECK(pool.submit(&raw_task_increment, &sum));
    }
    pool.wait_idle();
    CHECK(pool.pending_tasks() == 0u);
    CHECK(sum.load(std::memory_order_relaxed) == (50 * 51) / 2 + 10);

    /* Move semantics on ThreadPool */
    x3t::ThreadPool moved_pool = std::move(pool);
    CHECK(!pool.valid());
    CHECK(moved_pool.valid());
    std::atomic<int> final_task{0};
    CHECK(moved_pool.submit([&final_task]() { final_task.store(1, std::memory_order_release); }));
    moved_pool.wait_idle();
    CHECK(final_task.load(std::memory_order_acquire) == 1);

    std::printf("  [PASS] test_threads_tls_pool\n");
}

/* ========================================================================= */
/* 5. x3t::Endpoint                                                          */
/* ========================================================================= */

void test_endpoint() {
    std::printf("Running test_endpoint...\n");

    x3t::Endpoint empty_ep;
    CHECK(!empty_ep.valid());
    CHECK(!static_cast<bool>(empty_ep));
    CHECK(empty_ep.type() == X3T_EP_NONE);
    CHECK(empty_ep.to_string().empty());

    /* IPv4 host helper & parse/format roundtrip */
    auto ep4 = x3t::Endpoint::from_ipv4_host(127, 0, 0, 1, 8080);
    CHECK(ep4.valid());
    CHECK(ep4.type() == X3T_EP_IPV4);
    CHECK(ep4.ipv4_port_host() == 8080u);
    CHECK(ep4.to_string() == "127.0.0.1:8080");

    auto parsed4 = x3t::Endpoint::parse("127.0.0.1:8080");
    CHECK(parsed4.has_value());
    CHECK(*parsed4 == ep4);

    /* Verify operator== ignores ep.len discrepancies (6 vs sizeof(sockaddr_in)) */
    x3t_endpoint_t raw_ep = ep4.native();
    raw_ep.len = 16u;
    CHECK(x3t::Endpoint(raw_ep) == ep4);

    auto ep4_diff = x3t::Endpoint::from_ipv4_host(127, 0, 0, 1, 9090);
    CHECK(ep4_diff != ep4);

    /* IPv6 parse/format roundtrip */
    auto ep6 = x3t::Endpoint::parse("[::1]:9090");
    CHECK(ep6.has_value());
    CHECK(ep6->type() == X3T_EP_IPV6);
    CHECK(ep6->to_string() == "[::1]:9090");

    /* CAN roundtrip */
    auto ep_can = x3t::Endpoint::from_can(0x123u, 2u);
    CHECK(ep_can.type() == X3T_EP_CAN);
    CHECK(ep_can.to_string() == "can2:0x123");
    auto parsed_can = x3t::Endpoint::parse("can2:0x123");
    CHECK(parsed_can.has_value() && *parsed_can == ep_can);

    /* Serial roundtrip */
    auto ep_ser = x3t::Endpoint::from_serial(42u);
    CHECK(ep_ser.type() == X3T_EP_SERIAL);
    CHECK(ep_ser.to_string() == "serial:42");
    auto parsed_ser = x3t::Endpoint::parse("serial:42");
    CHECK(parsed_ser.has_value() && *parsed_ser == ep_ser);

    /* SHM roundtrip */
    auto ep_shm = x3t::Endpoint::from_shm(12345u, 3u);
    CHECK(ep_shm.type() == X3T_EP_SHM);
    CHECK(ep_shm.to_string() == "shm:12345:3");
    auto parsed_shm = x3t::Endpoint::parse("shm:12345:3");
    CHECK(parsed_shm.has_value() && *parsed_shm == ep_shm);

    auto parsed_shm_default = x3t::Endpoint::parse("shm:777");
    CHECK(parsed_shm_default.has_value() && *parsed_shm_default == x3t::Endpoint::from_shm(777u, 0u));

    /* Zero-heap format buffer checks & invalid string rejection */
    char tiny[4]{};
    CHECK(ep4.format(tiny, sizeof(tiny)) == X3T_ERR_NO_MEM);
    char exact[64]{};
    CHECK(ep4.format(exact, sizeof(exact)) == X3T_OK);
    CHECK(std::string_view(exact) == "127.0.0.1:8080");

    CHECK(!x3t::Endpoint::parse("").has_value());
    CHECK(!x3t::Endpoint::parse("invalid_endpoint_text").has_value());
    const char with_nul[] = "127.0.0.1:80\0extra";
    CHECK(!x3t::Endpoint::parse(std::string_view(with_nul, sizeof(with_nul) - 1u)).has_value());

    std::printf("  [PASS] test_endpoint\n");
}

/* ========================================================================= */
/* 6. x3t::UdpTransport                                                      */
/* ========================================================================= */

void test_udp_transport() {
    std::printf("Running test_udp_transport...\n");

    x3t::MemPool rx_pool = x3t::MemPool::create(2048u, 32u, X3T_MEMPOOL_CACHE_ALIGNED);
    CHECK(rx_pool.valid());

    x3t_result_t err = X3T_OK;
    auto receiver = x3t::UdpTransport::create(
        x3t::UdpConfig{}.with_bind_ip("127.0.0.1").with_bind_port(0u).with_non_blocking(true),
        &err);
    CHECK(x3t::ok(err) && receiver.valid());
    CHECK(std::string_view(receiver.driver_name()) == "udp");

    /* MTU clamping check */
    uint32_t huge_mtu = 1000000u;
    CHECK(receiver.set_max_payload_size(huge_mtu) == X3T_OK_CLAMPED);
    CHECK(huge_mtu <= 65507u);
    uint32_t mtu = 1472u;
    CHECK(receiver.set_max_payload_size(mtu) == X3T_OK);
    CHECK(receiver.max_payload_size().value_or(0u) == 1472u);

    /* Test set_rcvbuf_size with inout_bytes pointer */
    uint32_t rcv_sz = 131072u;
    CHECK(receiver.set_rcvbuf_size(&rcv_sz) == X3T_OK || receiver.set_rcvbuf_size(&rcv_sz) == X3T_OK_CLAMPED);
    CHECK(receiver.rcvbuf_size().has_value());

    /* Inject custom x3t::MemPool before open() */
    CHECK(receiver.set_mempool(rx_pool) == X3T_OK);
    CHECK(receiver.mempool() == rx_pool.native_handle());
    CHECK(receiver.set_reuseaddr(true) == X3T_OK);
    CHECK(receiver.open() == X3T_OK);

    const auto rx_port = receiver.bind_port();
    CHECK(rx_port.has_value() && *rx_port != 0u);
    const auto rx_ep = x3t::Endpoint::from_ipv4_host(127, 0, 0, 1, *rx_port);

    /* Verify RSS query option */
    const auto rss = receiver.query_rss_info();
    CHECK(rss.has_value());
    CHECK(rss->rx_queue_count >= 1u);

    /* Create sender using StaticStorage */
    x3t::StaticStorage<2048> tx_storage;
    auto sender = x3t::UdpTransport::init_static(
        tx_storage,
        x3t::UdpConfig{}.with_bind_ip("127.0.0.1").with_bind_port(0u).with_non_blocking(true),
        &err);
    CHECK(x3t::ok(err) && sender.valid());
    CHECK(sender.open() == X3T_OK);

    /* Batch send via TxMessage */
    const char* msgs_text[3] = {"udp_batch_0", "udp_batch_1", "udp_batch_2"};
    x3t_iovec_t iovs[3]{};
    x3t_tx_msg_t tx_descs[3]{};
    for (size_t i = 0u; i < 3u; ++i) {
        tx_descs[i] = x3t::TxMessage::from_buffer(
            rx_ep, msgs_text[i], std::strlen(msgs_text[i]), iovs[i]).native();
    }
    CHECK(sender.send_batch(tx_descs, 3u) == 3);

    /* Receive via RxBatch and verify RAII auto-release restores custom MemPool */
    CHECK(rx_pool.available() == 32u);
    {
        size_t total_recvd = 0u;
        std::vector<std::string> got;
        for (int attempt = 0; attempt < 20 && total_recvd < 3u; ++attempt) {
            if (receiver.poll(200u) == X3T_OK) {
                x3t::RxBatch<16> batch;
                const int n = receiver.recv_batch(batch);
                CHECK(n > 0);
                CHECK(batch.size() == static_cast<size_t>(n));
                CHECK(rx_pool.available() == 32u - batch.size());
                for (size_t i = 0u; i < batch.size(); ++i) {
                    CHECK(rx_pool.owns(batch[i].payload));
                    got.emplace_back(batch.payload_view(i));
                }
                total_recvd += batch.size();
                /* batch destructor automatically releases chunks back to rx_pool */
            }
        }
        CHECK(total_recvd == 3u);
        CHECK(got[0] == "udp_batch_0" && got[1] == "udp_batch_1" && got[2] == "udp_batch_2");
    }
    CHECK(rx_pool.available() == 32u);

    /* One-destination mode + connected send(string_view) + scatter-gather send_iov */
    CHECK(sender.set_one_destination(rx_ep) == X3T_OK);
    const auto one_dst = sender.one_destination();
    CHECK(one_dst.has_value() && *one_dst == rx_ep);

    /* Test TxMessage::from_buffer(nullptr, len > 0) sets iov_base = nullptr and causes send_batch to reject */
    x3t_iovec_t bad_iov{};
    x3t_tx_msg_t bad_tx = x3t::TxMessage::from_buffer(rx_ep, nullptr, 100u, bad_iov).native();
    CHECK(sender.send_batch(&bad_tx, 1u) == X3T_ERR_INVALID_ARG);

    CHECK(sender.send(std::string_view("connected_msg")) == 1);
    CHECK(sender.send_iov({x3t::make_iov("partA-"), x3t::make_iov("partB")}) == 1);

    /* Receive using RxLease over runtime vector */
    std::vector<x3t_rx_msg_t> lease_buf(8u);
    std::vector<std::string> lease_got;
    for (int attempt = 0; attempt < 20 && lease_got.size() < 2u; ++attempt) {
        if (receiver.poll(200u) == X3T_OK) {
            int rc = 0;
            auto lease = receiver.recv_lease(lease_buf.data(), lease_buf.size(), &rc);
            CHECK(rc > 0 && lease.size() == static_cast<size_t>(rc));
            for (size_t i = 0u; i < lease.size(); ++i) {
                lease_got.emplace_back(lease.payload_view(i));
            }
        }
    }
    CHECK(lease_got.size() == 2u);
    CHECK(lease_got[0] == "connected_msg");
    CHECK(lease_got[1] == "partA-partB");
    CHECK(rx_pool.available() == 32u);

    CHECK(sender.clear_one_destination() == X3T_OK);
    CHECK(!sender.one_destination().has_value());

    /* Move semantics (including polymorphic move to base x3t::Transport) */
    x3t::Transport base_rx = std::move(receiver);
    CHECK(!receiver.valid());
    CHECK(base_rx.valid());
    CHECK(sender.send(rx_ep, std::string_view("after_move")) == 1);
    CHECK(base_rx.poll(500u) == X3T_OK);
    {
        x3t::RxBatch<4> batch;
        CHECK(base_rx.recv_batch(batch) == 1);
        CHECK(batch.payload_view(0u) == "after_move");
    }
    CHECK(rx_pool.available() == 32u);

    /* Destroy transports before rx_pool & tx_storage go out of scope */
    base_rx.reset();
    sender.reset();

    std::printf("  [PASS] test_udp_transport\n");
}

/* ========================================================================= */
/* 7. x3t::TcpTransport                                                      */
/* ========================================================================= */

void test_tcp_transport() {
    std::printf("Running test_tcp_transport...\n");

    x3t::MemPool srv_pool = x3t::MemPool::create(4096u, 16u, X3T_MEMPOOL_CACHE_ALIGNED);
    CHECK(srv_pool.valid());

    x3t_result_t err = X3T_OK;
    auto server = x3t::TcpTransport::create(
        x3t::TcpConfig::server("127.0.0.1", 0u, true).with_initial_mtu(4096u),
        &err);
    CHECK(x3t::ok(err) && server.valid());
    CHECK(std::string_view(server.driver_name()) == "tcp");
    CHECK(server.set_reuseaddr(true) == X3T_OK);
    CHECK(server.set_backlog(8u) == X3T_OK);
    CHECK(server.set_nodelay(true) == X3T_OK);
    CHECK(server.set_keepalive(true) == X3T_OK);
    CHECK(server.is_keepalive().value_or(false));
    CHECK(server.set_max_clients(16u) == X3T_OK);
    CHECK(server.max_clients().value_or(0u) == 16u);
    CHECK(server.set_mempool(srv_pool) == X3T_OK);
    CHECK(server.open() == X3T_OK);

    const auto port = server.bind_port();
    CHECK(port.has_value() && *port != 0u);
    CHECK(server.is_server().value_or(false));
    CHECK(server.client_count().value_or(0u) == 0u);

    auto client = x3t::TcpTransport::create(
        x3t::TcpConfig::client("127.0.0.1", *port, true).with_initial_mtu(4096u),
        &err);
    CHECK(x3t::ok(err) && client.valid());
    CHECK(client.open() == X3T_OK);

    /* Complete non-blocking handshake */
    CHECK(server.poll(2000u) == X3T_OK);
    CHECK(client.poll(2000u) == X3T_OK);
    CHECK(server.client_count().value_or(0u) == 1u);

    /* Scatter-gather send_iov from client -> server */
    const std::string_view h = "HDR:";
    const std::string_view b = "TCP_SCATTER_GATHER_PAYLOAD";
    CHECK(client.send_iov({x3t::make_iov(h), x3t::make_iov(b)}) == 1);

    /* Server receives into RxBatch and echoes back */
    CHECK(server.poll(2000u) == X3T_OK);
    {
        x3t::RxBatch<8> srv_rx;
        CHECK(server.recv_batch(srv_rx) == 1);
        CHECK(srv_pool.owns(srv_rx[0].payload));
        CHECK(srv_pool.available() == 15u);
        CHECK(srv_rx.payload_view(0u) == "HDR:TCP_SCATTER_GATHER_PAYLOAD");

        /* Echo back to client */
        CHECK(server.send(srv_rx.payload_view(0u)) == 1);
    }
    /* RxBatch destructor returned the chunk to srv_pool */
    CHECK(srv_pool.available() == 16u);

    /* Client receives echoed payload */
    CHECK(client.poll(2000u) == X3T_OK);
    {
        x3t::RxBatch<8> cli_rx;
        CHECK(client.recv_batch(cli_rx) == 1);
        CHECK(cli_rx.payload_view(0u) == "HDR:TCP_SCATTER_GATHER_PAYLOAD");
    }

    const auto tcp_rss = server.query_rss_info();
    CHECK(tcp_rss.has_value());
    CHECK(tcp_rss->rx_queue_count >= 1u);

    client.reset();
    server.reset();

    std::printf("  [PASS] test_tcp_transport\n");
}

/* ========================================================================= */
/* 8. x3t::ShmTransport                                                      */
/* ========================================================================= */

void test_shm_transport() {
    std::printf("Running test_shm_transport...\n");

    const std::string chan = "x3t_cpp_shm_" + std::to_string(current_pid());

    x3t::MemPool srv_pool = x3t::MemPool::create(4096u, 32u, X3T_MEMPOOL_CACHE_ALIGNED);
    CHECK(srv_pool.valid());

    /* Server via StaticStorage + option setters */
    x3t::StaticStorage<4096> srv_storage;
    x3t_result_t err = X3T_OK;
    auto server = x3t::ShmTransport::init_static(srv_storage, nullptr, &err);
    CHECK(x3t::ok(err) && server.valid());
    CHECK(std::string_view(server.driver_name()) == "shm");

    CHECK(server.set_channel_name(chan) == X3T_OK);
    const auto queried_name = server.channel_name();
    CHECK(queried_name.has_value() && *queried_name == chan);

    CHECK(server.set_is_server(true) == X3T_OK);
    CHECK(server.is_server().value_or(false));

    /* Non-power-of-2 ring size must round up & return X3T_OK_CLAMPED */
    uint32_t req_ring = 100000u;
    const x3t_result_t ring_rc = server.set_ring_size(req_ring);
    CHECK(ring_rc == X3T_OK_CLAMPED);
    CHECK(req_ring == 131072u);
    CHECK(server.ring_size().value_or(0u) == 131072u);

    CHECK(server.set_spin_count(500u) == X3T_OK);
    CHECK(server.spin_count().value_or(0u) == 500u);
    CHECK(server.set_max_clients(4u) == X3T_OK);
    CHECK(server.max_clients().value_or(0u) == 4u);
    CHECK(server.set_max_payload_size(4096u) == X3T_OK);
    CHECK(server.set_nonblocking(true) == X3T_OK);
    CHECK(server.set_mempool(srv_pool) == X3T_OK);

    CHECK(server.open() == X3T_OK);
    CHECK(!server.is_peer_connected());
    CHECK(server.client_count().value_or(0u) == 0u);

    /* Client via ShmConfig::client */
    auto client = x3t::ShmTransport::create(
        x3t::ShmConfig::client(chan.c_str(), true).with_initial_mtu(4096u).with_spin_count(500u),
        &err);
    CHECK(x3t::ok(err) && client.valid());
    CHECK(client.open() == X3T_OK);

    CHECK(server.is_peer_connected());
    CHECK(client.is_peer_connected());
    CHECK(server.client_count().value_or(0u) == 1u);

    /* Client -> Server: normal + scatter-gather + 0-byte payload */
    CHECK(client.send(std::string_view("shm_hello")) == 1);
    CHECK(client.send_iov({x3t::make_iov("SG1_"), x3t::make_iov("SG2")}) == 1);
    CHECK(client.send(nullptr, 0u) == 1);

    CHECK(server.poll(1000u) == X3T_OK);
    {
        x3t::RxBatch<16> rx;
        const int n = server.recv_batch(rx);
        CHECK(n == 3);
        CHECK(srv_pool.available() == 29u);
        for (size_t i = 0u; i < rx.size(); ++i) {
            CHECK(srv_pool.owns(rx[i].payload));
            CHECK(rx.src(i).type() == X3T_EP_SHM);
        }
        CHECK(rx.payload_view(0u) == "shm_hello");
        CHECK(rx.payload_view(1u) == "SG1_SG2");
        CHECK(rx[2].len == 0u && rx.payload_view(2u).empty());

        /* Echo all 3 back to client */
        CHECK(server.send(rx.payload_view(0u)) == 1);
        CHECK(server.send(rx.payload_view(1u)) == 1);
        CHECK(server.send(nullptr, 0u) == 1);
    }
    /* RxBatch destructor released all 3 chunks back to srv_pool */
    CHECK(srv_pool.available() == 32u);

    /* Client receives echoed messages */
    CHECK(client.poll(1000u) == X3T_OK);
    {
        x3t::RxBatch<16> cli_rx;
        const int n = client.recv_batch(cli_rx);
        CHECK(n == 3);
        CHECK(cli_rx.payload_view(0u) == "shm_hello");
        CHECK(cli_rx.payload_view(1u) == "SG1_SG2");
        CHECK(cli_rx[2].len == 0u);
    }

    /* Closing client updates server peer connectivity */
    CHECK(client.close() == X3T_OK);
    CHECK(!server.is_peer_connected());

    /* Destroy transports before srv_storage and srv_pool leave scope */
    client.reset();
    server.reset();

    std::printf("  [PASS] test_shm_transport\n");
}

/* ========================================================================= */
/* 9. Custom VTable Driver through x3t::Transport                            */
/* ========================================================================= */

struct MockTransport {
    x3t_transport_t base;
    bool            opened;
    uint32_t        custom_opt;
    int             release_calls;
};

extern const x3t_transport_ops_t g_mock_ops;

x3t_result_t mock_init_static(x3t_transport_t* storage, size_t storage_size, const void*) {
    if (!storage) return X3T_ERR_INVALID_ARG;
    if (storage_size < sizeof(MockTransport)) return X3T_ERR_NO_MEM;
    auto* m = reinterpret_cast<MockTransport*>(storage);
    std::memset(m, 0, sizeof(*m));
    m->base.ops = &g_mock_ops;
    m->base.max_payload_size = 512u;
    m->base.max_batch_size = 8u;
    m->base.is_static = true;
    m->custom_opt = 7u;
    return X3T_OK;
}

x3t_result_t mock_create(x3t_transport_t** out, const void* cfg) {
    if (!out) return X3T_ERR_INVALID_ARG;
    auto* m = static_cast<MockTransport*>(std::calloc(1u, sizeof(MockTransport)));
    if (!m) return X3T_ERR_NO_MEM;
    (void)mock_init_static(&m->base, sizeof(MockTransport), cfg);
    m->base.is_static = false;
    *out = &m->base;
    return X3T_OK;
}

void mock_destroy(x3t_transport_t* t) {
    if (!t) return;
    if (!t->is_static) {
        std::free(t);
    }
}

x3t_result_t mock_open(x3t_transport_t* t) {
    reinterpret_cast<MockTransport*>(t)->opened = true;
    return X3T_OK;
}

x3t_result_t mock_close(x3t_transport_t* t) {
    reinterpret_cast<MockTransport*>(t)->opened = false;
    return X3T_OK;
}

int mock_send_batch(x3t_transport_t* t, const x3t_tx_msg_t*, size_t count) {
    return reinterpret_cast<MockTransport*>(t)->opened ? static_cast<int>(count) : X3T_ERR_NOT_READY;
}

int mock_recv_batch(x3t_transport_t*, x3t_rx_msg_t*, size_t) {
    return X3T_ERR_WOULD_BLOCK;
}

void mock_release_batch(x3t_transport_t* t, x3t_rx_msg_t*, size_t count) {
    reinterpret_cast<MockTransport*>(t)->release_calls += static_cast<int>(count);
}

void mock_get_caps(const x3t_transport_t* t, x3t_transport_caps_t* out_caps) {
    out_caps->max_payload_size = t->max_payload_size;
    out_caps->max_batch_size = t->max_batch_size;
    out_caps->flags = 0u;
}

x3t_result_t mock_set_opt(x3t_transport_t* t, uint32_t opt, void* optval, size_t optlen) {
    auto* m = reinterpret_cast<MockTransport*>(t);
    if (opt == X3T_OPT_DRIVER_SPECIFIC_BASE + 1u && optlen >= sizeof(uint32_t)) {
        m->custom_opt = *static_cast<uint32_t*>(optval);
        return X3T_OK;
    }
    return X3T_ERR_UNSUPPORTED;
}

x3t_result_t mock_get_opt(const x3t_transport_t* t, uint32_t opt, void* optval, size_t* optlen) {
    const auto* m = reinterpret_cast<const MockTransport*>(t);
    if (opt == X3T_OPT_DRIVER_SPECIFIC_BASE + 1u && *optlen >= sizeof(uint32_t)) {
        *static_cast<uint32_t*>(optval) = m->custom_opt;
        *optlen = sizeof(uint32_t);
        return X3T_OK;
    }
    return X3T_ERR_UNSUPPORTED;
}

x3t_result_t mock_poll(x3t_transport_t*, uint32_t) {
    return X3T_ERR_WOULD_BLOCK;
}

const x3t_transport_ops_t g_mock_ops = {
    "mock",
    sizeof(MockTransport),
    mock_create,
    mock_init_static,
    mock_destroy,
    mock_open,
    mock_close,
    mock_send_batch,
    mock_recv_batch,
    mock_release_batch,
    mock_get_caps,
    mock_set_opt,
    mock_get_opt,
    mock_poll
};

void test_custom_vtable_driver() {
    std::printf("Running test_custom_vtable_driver...\n");

    x3t_result_t err = X3T_OK;

    /* Undersized static storage must fail cleanly with X3T_ERR_NO_MEM */
    x3t::StaticStorage<8> tiny_storage;
    auto bad = x3t::Transport::init_static(tiny_storage, &g_mock_ops, nullptr, &err);
    CHECK(!bad.valid() && err == X3T_ERR_NO_MEM);

    /* Static custom driver */
    x3t::StaticStorage<sizeof(MockTransport)> storage;
    auto t = x3t::Transport::init_static(storage, &g_mock_ops, nullptr, &err);
    CHECK(err == X3T_OK && t.valid());

    CHECK(std::string_view(t.driver_name()) == "mock");
    CHECK(t.caps().max_payload_size == 512u);
    CHECK(t.open() == X3T_OK);
    CHECK(t.send(std::string_view("hello")) == 1);

    constexpr uint32_t kCustomOpt = X3T_OPT_DRIVER_SPECIFIC_BASE + 1u;
    CHECK(t.get_opt<uint32_t>(kCustomOpt).value_or(0u) == 7u);
    CHECK(t.set_opt(kCustomOpt, uint32_t{42u}) == X3T_OK);
    CHECK(t.get_opt<uint32_t>(kCustomOpt).value_or(0u) == 42u);

    CHECK(t.close() == X3T_OK);
    t.reset();

    /* Dynamic custom driver via Transport::create */
    auto dyn = x3t::Transport::create(&g_mock_ops, nullptr, &err);
    CHECK(err == X3T_OK && dyn.valid());
    CHECK(std::string_view(dyn.driver_name()) == "mock");
    CHECK(dyn.open() == X3T_OK);
    CHECK(dyn.send(std::string_view("dynamic")) == 1);
    CHECK(dyn.close() == X3T_OK);

    std::printf("  [PASS] test_custom_vtable_driver\n");
}

} /* namespace */

int main() {
    test_ring_buffer();
    test_mempool();
    test_spsc_queue();
    test_threads_tls_pool();
    test_endpoint();
    test_udp_transport();
    test_tcp_transport();
    test_shm_transport();
    test_custom_vtable_driver();

    if (g_failures == 0) {
        std::printf("\nALL C++17 WRAPPER TESTS PASSED!\n");
        return 0;
    }
    std::fprintf(stderr, "\nC++17 WRAPPER TESTS FAILED (%d failures)\n", g_failures);
    return 1;
}
