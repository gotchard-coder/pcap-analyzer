#include "captureworker.h"

#include <QElapsedTimer>

#include <pcap.h>

CaptureWorker::CaptureWorker(QObject *parent)
    : QObject(parent)
{
}

CaptureWorker::~CaptureWorker()
{
    stop();
}

void CaptureWorker::start(const QString &device, const QString &filter)
{
    char errbuf[PCAP_ERRBUF_SIZE]={0};

    // pcap_open_live(设备名, snaplen, 混杂模式, 读超时ms, 错误缓冲)
    pcap_t *h=pcap_open_live(device.toLocal8Bit().constData(),
                             65535,   // snaplen：整包都收
                             1,       // 1 = 混杂模式（不是发给你的包也收）
                             200,     // 读超时(ms)：让循环有机会检查 m_running
                             errbuf);
    if(!h){
        emit error(QStringLiteral("打开网卡失败：")+QString::fromLocal8Bit(errbuf));
        return;
    }

    // BPF 过滤表达式（可留空）。写错了必须报出来，不然用户以为"过滤没生效"
    if(!filter.isEmpty()){
        bpf_program prog;
        if(pcap_compile(h,&prog,filter.toLocal8Bit().constData(),1,
                        PCAP_NETMASK_UNKNOWN)!=0){
            emit error(QStringLiteral("过滤表达式有错：")
                       +QString::fromLocal8Bit(pcap_geterr(h)));
            pcap_close(h);
            return;
        }
        pcap_setfilter(h,&prog);
        pcap_freecode(&prog);
    }

    m_running=true;

    PacketBatch batch;
    QElapsedTimer pushTimer;   // 多久该投递一批
    QElapsedTimer statTimer;   // 多久该报一次统计
    pushTimer.start();
    statTimer.start();
    quint64 total=0;

    while(m_running){
        // 9.4：抓包过程中换了过滤表达式？在这里应用
        //   pcap_setfilter 在"同一个采集线程"里调用是安全的；但不能从别的线程调
        {
            QString newFilter;
            bool dirty=false;
            {
                QMutexLocker lock(&m_filterMutex);
                if(m_filterDirty){
                    newFilter=m_pendingFilter;
                    m_filterDirty=false;
                    dirty=true;
                }
            }
            if(dirty){
                bpf_program np;
                if(pcap_compile(h,&np,newFilter.toLocal8Bit().constData(),1,
                                PCAP_NETMASK_UNKNOWN)!=0){
                    emit error(QStringLiteral("新过滤表达式有错（旧的继续用）：")
                               +QString::fromLocal8Bit(pcap_geterr(h)));
                }else{
                    pcap_setfilter(h,&np);
                    pcap_freecode(&np);
                }
            }
        }

        pcap_pkthdr *hdr=nullptr;
        const u_char *pkt=nullptr;
        const int r=pcap_next_ex(h,&hdr,&pkt);

        if(r==1){
            // 收到一个包：它的字节接在 batch.blob 后面
            batch.starts<<batch.blob.size();
            batch.lens<<int(hdr->caplen);
            batch.tss<<qint64(hdr->ts.tv_sec)*1000000+qint64(hdr->ts.tv_usec);
            batch.blob.append(reinterpret_cast<const char *>(pkt),int(hdr->caplen));
            ++total;

            // 每 100ms 或攒够 4MB 才投递一批 —— 绝对不能一个包发一次信号
            if(pushTimer.elapsed()>=100||batch.blob.size()>4*1024*1024){
                emit batchReady(batch);
                batch=PacketBatch();
                pushTimer.restart();
            }
        }else if(r==-1){
            emit error(QStringLiteral("抓包出错，网卡可能已断开"));
            break;
        }else if(r==-2){
            break;   // pcap_breakloop / 文件读完
        }
        // r == 0 = 读超时（这 200ms 没包），什么都不做，继续循环
        //           —— 靠它才能每 200ms 检查一次 m_running（不然 stop 了也退不出来）

        if(statTimer.elapsed()>=1000){
            pcap_stat ps{};
            const quint64 drop=(pcap_stats(h,&ps)==0)?ps.ps_drop:0;
            emit stats(total,drop);
            statTimer.restart();
        }
    }

    // 收尾：把最后没投递出去的那批也发掉
    if(!batch.lens.isEmpty())
        emit batchReady(batch);

    pcap_close(h);
    m_running=false;
}

void CaptureWorker::stop()
{
    m_running=false;
}

void CaptureWorker::setFilter(const QString &filter)
{
    QMutexLocker lock(&m_filterMutex);
    m_pendingFilter=filter;
    m_filterDirty=true;
}
