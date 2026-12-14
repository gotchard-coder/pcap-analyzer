#ifndef WIDGET_H
#define WIDGET_H

#include <QByteArray>
#include <QList>
#include <QWidget>
#include "captureworker.h"   // PacketBatch / CaptureWorker（9.3）

QT_BEGIN_NAMESPACE
class QLabel;
class QTableWidget;
class QTreeWidget;
class QPlainTextEdit;
class QTreeWidgetItem;
class QComboBox;
class QLineEdit;
class QThread;
class QPushButton;
class QDragEnterEvent;
class QDropEvent;
QT_END_NAMESPACE

class Widget : public QWidget
{
    Q_OBJECT

public:
    explicit Widget(QWidget *parent = 0);  // explicit = 禁止隐式转换
    ~Widget();

protected:
    // 把 .pcap 文件拖进窗口（8.3）
    void dragEnterEvent(QDragEnterEvent *e) override;
    void dropEvent(QDropEvent *e) override;

private slots: // 槽函数写在这里
    void onTableClicked(int row); // 表格被点击时自动调用

    // 树上的某一项被点击时自动调用
    void onTreeClicked(QTreeWidgetItem *item,int column);

    void onOpenFile();  // 点"打开文件"按钮（8.3）

    void onToggleCapture();                     // 开始/停止抓包（9.3）
    void onBatch(const PacketBatch &b);         // 收到一批实时包（9.3）
    void onStats(quint64 total, quint64 drop);  // 每秒统计（9.3）

private:
    void resetData();   // 清空表格和数据
    bool loadPcap(const QString &path);// 读文件 + 扫包 + 填表
    void fillRow(int row,int start,int len,qint64 tsUs);
    void fillDeviceList();   // 9.1 枚举网卡，填进下拉框

    QLabel *m_label=nullptr;
    QTableWidget *m_table=nullptr; // 表格控件
    QTreeWidget *m_tree=nullptr; // 右边的协议分层树
    QPlainTextEdit *m_hex=nullptr; // 右下角的十六进制视图
    QPushButton *m_openBtn=nullptr; // "打开文件"按钮（8.3）
    QComboBox *m_devBox=nullptr; // 9.1 网卡下拉框
    QLineEdit *m_filterEdit=nullptr; // 9.4 过滤表达式输入框
    QPushButton *m_capBtn=nullptr;     // "开始/停止抓包"按钮（9.3）
    QThread *m_capThread=nullptr;      // 采集线程（9.3）
    CaptureWorker *m_worker=nullptr;   // 采集对象（9.3）
    bool m_live=false;                 // 是否正在抓包（9.3）
    quint64 m_captured=0;              // 一共抓到多少包（9.3）
    qint64 m_maxBytes=200LL*1024*1024; // 缓存上限 200MB（9.3）

    QByteArray m_data; // 整个文件的字节（点击时还要用)
    QList<int> m_packetStarts; // 每个包的"包数据"从文件的第几字节开始
    QList<int> m_packetLens;  // 每个包的长度
    bool m_littleEndian=true; // 文件的字节序（点击时解析还要用）

    enum { kMaxRows=20000 };   // 表格最多插这么多行，再多的只计数（9.3）
};

#endif // WIDGET_H
