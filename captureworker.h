#ifndef CAPTUREWORKER_H
#define CAPTUREWORKER_H

#include <QByteArray>
#include <QObject>
#include <QString>
#include <QVector>
#include <QMutex>

#include <atomic>

// 一批包：字节首尾相接放在 blob 里，其余三个数组按下标一一对应
struct PacketBatch
{
    QByteArray      blob;   // 这批包的原始字节拼在一起
    QVector<int>    starts; // 每个包在 blob 里的起始位置
    QVector<int>    lens;   // 每个包的长度（caplen）
    QVector<qint64> tss;    // 每个包的微秒时间戳
};
Q_DECLARE_METATYPE(PacketBatch)   // 让这个类型能跨线程用信号传

// 采集线程：在子线程里跑 pcap_next_ex 循环，攒够 100ms 或 4MB 投递一批
class CaptureWorker : public QObject
{
    Q_OBJECT

public:
    explicit CaptureWorker(QObject *parent = nullptr);
    ~CaptureWorker();

public slots:
    void start(const QString &device, const QString &filter); // 进入抓包循环（阻塞）
    void stop(); // 只置标志，从界面线程调用

public:
    // 9.4：界面线程直接调用（内部加锁，线程安全，不走信号队列）
    //      —— 抓包过程中换过滤表达式用
    void setFilter(const QString &filter);

signals:
    void batchReady(const PacketBatch &batch);   // 一批包攒好了
    void stats(quint64 captured, quint64 dropped); // 每秒统计
    void error(const QString &msg);      // 出错了

private:
    // 用 atomic 而不是 volatile：界面线程写、采集线程读，要真正的原子语义
    std::atomic<bool> m_running{false};

    // 9.4：抓包过程中"换过滤表达式"用
    QMutex m_filterMutex;
    QString m_pendingFilter;
    bool m_filterDirty=false;
};

#endif // CAPTUREWORKER_H
