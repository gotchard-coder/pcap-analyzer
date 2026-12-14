#ifndef WIDGET_H
#define WIDGET_H

#include <QByteArray>
#include <QList>
#include <QWidget>

QT_BEGIN_NAMESPACE
class QLabel;
class QTableWidget;
class QTreeWidget;
class QPlainTextEdit;
class QTreeWidgetItem;
class QComboBox;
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

    QByteArray m_data; // 整个文件的字节（点击时还要用)
    QList<int> m_packetStarts; // 每个包的"包数据"从文件的第几字节开始
    QList<int> m_packetLens;  // 每个包的长度
    bool m_littleEndian=true; // 文件的字节序（点击时解析还要用）
};

#endif // WIDGET_H
