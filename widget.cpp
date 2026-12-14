#include <pcap.h>   // ★ 放最前面：pcap.h 会引入 winsock2.h，和 Qt 的头一起 include 容易冲突
#include "widget.h"
#include <QLabel>
#include <QVBoxLayout>
#include <QFile>
#include <QTableWidget> //表格类
#include <QTableWidgetItem> //表格里的一格
#include <QHeaderView> //表头相关
#include <QAbstractItemView> //下面要用它的常量（禁止编辑、整行选中）
#include <QSplitter> //左右分栏
#include <QTreeWidget> // 树
#include <QTreeWidgetItem> // 树里的一项
#include <QPlainTextEdit> // 十六进制视图（只读的多行文本框）
#include <QFont> // 设置等宽字体
#include <QScrollBar> // 让十六进制视图的滚动条回到最上面
#include <QTextEdit> // 下面要用 QTextEdit::ExtraSelection（给文字加底色）
#include <QTextBlock> // 要用 QTextBlock::position() 定位到某一行
#include <QTextDocument> // document()->findBlockByNumber(rowNum)→ 拿到这一行的 QTextBlock
#include <QColor> // 高亮用的颜色
#include <QThread>          // 9.3 采集线程
#include <QMetaType>        // 9.3 qRegisterMetaType 要用
#include <QLineEdit>        // 9.4 过滤表达式输入框
#include <QComboBox>        // 9.1 网卡下拉框
#include <QPushButton>      // 8.3 "打开文件"按钮
#include <QHBoxLayout>      // 8.3 把按钮横着排一行
#include <QFileDialog>      // 8.3 选文件对话框
#include <QMimeData>        // 8.3 拖拽：从里面取文件路径
#include <QDragEnterEvent>  // 8.3
#include <QDropEvent>       // 8.3
#include <QUrl>             // 8.3

static quint16 readU16(const QByteArray &d,int offset,bool littleEndian){
    if(offset+2>d.size())
        return 0;

    const quint8 b0=static_cast<unsigned char>(d.at(offset));
    const quint8 b1=static_cast<unsigned char>(d.at(offset+1));

    // 根据大小端判断两个字节谁是高位谁是低位
    // | 是按位或：把2个字节拼起来
    if(littleEndian)
        return static_cast<quint16>(b0|(b1<<8)); // 小端：低位字节在前
    return static_cast<quint16>(b0<<8|b1); // 大端：高位字节在前
}

static quint32 readU32(const QByteArray &d,int offset,bool littleEndian){
    if(offset+4>d.size())
        return 0;

    const quint8 b0=static_cast<unsigned char>(d.at(offset));
    const quint8 b1=static_cast<unsigned char>(d.at(offset+1));
    const quint8 b2=static_cast<unsigned char>(d.at(offset+2));
    const quint8 b3=static_cast<unsigned char>(d.at(offset+3));

    if(littleEndian)
        return static_cast<quint32>(b0|(b1<<8)|(b2<<16)|(b3<<24));
    return static_cast<quint32>((b0<<24)|(b1<<16)|(b2<<8)|b3);
}

// 把 6 个字节变成 "11:22:33:44:55:66" 这样的 MAC 地址文字
static QString macToString(const QByteArray &d,int offset){
    if(offset+6>d.size())
        return "";

    QStringList parts; // 用来存放6个分段，比如["11","22","33","44","55","66"]

    // MAC固定6字节，循环读6次
    for(int i=0;i<6;++i){
        // .arg( 要转的数字, 最小宽度, 进制, 填充字符 )
        parts<<QString("%1").arg(
                   static_cast<unsigned char>(d.at(offset+i)),
                   2, // 最少输出2个字符
                   16, // 进制：16进制
                   QLatin1Char('0') //不够两位前面补0，0x5 → "05"而不是"5"
                   );
    }
    // 把列表里6个字符串用 : 拼接在一起
    return parts.join(QLatin1Char(':'));
}

// 把 4 个字节变成 "192.168.1.5" 这样的 IPv4 地址文字
static QString ipv4ToString(const QByteArray &d,int offset){
    if(offset+4>d.size()) return "";

    return QString("%1.%2.%3.%4")
            .arg(static_cast<unsigned char>(d.at(offset)))
            .arg(static_cast<unsigned char>(d.at(offset+1)))
            .arg(static_cast<unsigned char>(d.at(offset+2)))
            .arg(static_cast<unsigned char>(d.at(offset+3)));
}

/**
 * @brief 解析DNS域名，支持【长度+字符串】普通段 + DNS压缩指针
 * @param d        整个数据包的原始字节数组（QByteArray）
 * @param start    域名开始的【全局字节下标】(在m_data里的位置)
 * @param dnsBase  DNS报文头部在m_data里的全局起始下标（压缩指针偏移是相对DNS报文开头）
 * @param endPos   输出参数(引用)：域名消耗完之后，下一个字段的全局下标
 * @return 拼接好的域名，例如 www.baidu.com
 */
static QString dnsName(const QByteArray &d, int start, int dnsBase, int &endPos)
{
    QString name;               // 保存最终拼接的域名
    int pos = start;            // 当前读取的全局下标
    endPos = start;             // 默认结束位置
    int jumps = 0;              // 指针跳转计数，防止恶意包死循环

    while (pos >= 0 && pos < d.size())
    {
        // 取出当前1字节
        const int len = static_cast<unsigned char>(d.at(pos));

        // 情况1：len == 0，域名正常结束（0x00终止符）
        if (len == 0)
        {
            // 没有发生指针跳转，终止符就是域名结尾
            if (jumps == 0)
                endPos = pos + 1;
            break;
        }

        // 情况2：最高两位是 11，代表【DNS压缩指针】（占2字节）
        if ((len & 0xC0) == 0xC0)
        {
            // 越界保护：指针需要2个字节，不够直接退出
            if (pos + 1 >= d.size())
                break;

            // 第一次碰到指针：域名只占用这2字节，下一个字段在指针之后
            if (jumps == 0)
                endPos = pos + 2;

            // 取出14位偏移：低6bit(来自第一字节) + 完整第二字节
            const int ptr = ((len & 0x3F) << 8) | static_cast<unsigned char>(d.at(pos + 1));
            jumps++;

            // 最多允许跳转8次，防止循环指针死循环
            if (jumps > 8)
                break;

            // 指针偏移是【相对于DNS报文头部】，要换算成全局下标
            pos = dnsBase + ptr;
            continue; // 跳到目标位置，继续读取域名
        }

        // 情况3：普通域名段，len为本段字符个数
        ++pos; // 跳过长度字节，pos指向文本开头
        // 越界防御
        if (pos + len > d.size())
            break;

        // 不是第一段域名，前面加小数点分隔
        if (!name.isEmpty())
            name += QLatin1Char('.');

        // 截取len个字节，转ASCII字符串拼接到域名
        name += QString::fromLatin1(d.mid(pos, len));

        // pos移动到下一段的长度字节位置
        pos += len;
    }

    return name;
}

// 把一段字节变成经典的"十六进制视图"文字（就是 Wireshark 下面那块）
// 生成的样子（每行 16 字节）：
// 0000  11 22 33 44 55 66 aa bb  cc dd ee 01 08 00 45 00   ."3DUf........E.
static QString hexDump(const QByteArray &d,int start,int len){
    QString text;
    // i = 这一行从第几字节开始；每行 16 个字节，所以一次 +16
    for(int i=0;i<len;i+=16){
        // ① 行首：这一行的起始偏移，4 位十六进制（0000、0010、0020……）
        //    .arg(值, 位数, 进制, 补位字符)
        text+=QString("%1  ").arg(i,4,16,QLatin1Char('0'));

        QString ascii; // 右边那一列 ASCII 文字
        for(int j=0;j<16;j++){ // 一行固定留 16 个字节的位置
            if(i+j<len){
                // ② 一个字节 = 2 位十六进制
                const unsigned char b=
                        static_cast<unsigned char>(d.at(start+i+j));
                text+=QString("%1 ").arg(b,2,16,QLatin1Char('0'));
                // ③ 顺手拼右边那列：能显示的字符照原样，
                //  不能显示的（0x00、换行这些控制符）用点代替
                ascii+=(b>=32&&b<127)?QLatin1Char(static_cast<char>(b))
                                    :QLatin1Char('.');
            }else{
                // 最后一行可能凑不满 16 字节，补 3 个空格，好让右边那列对齐
                text+=QStringLiteral("   ");
            }
            if(j==7)  // 第 8 个字节后面多空一格，眼睛好数（Wireshark 也这样）
                text+=QLatin1Char(' ');
        }
        // ④ 这一行拼完：一个空格 + ASCII 列 + 换行
        text+=QStringLiteral(" ")+ascii+QLatin1Char('\n');
    }

    return text;
}

// 建一个"字段 / 值"子节点，并顺手记住它对应包里哪几个字节
static QTreeWidgetItem *addField(QTreeWidgetItem *parent,const QString &name,
                                 const QString &value,int offset,int len){
    // QTreeWidgetItem(父节点, 每一列的文字) —— 和以前一样
    QTreeWidgetItem *item = new QTreeWidgetItem(parent,QStringList()<<name<<value);
    // setData：往节点上"挂"一点看不见的自定义数据
    //   Qt::UserRole 是 Qt 留给用户自己用的编号，不会和内置的冲突
    item->setData(0,Qt::UserRole,offset); // 第 0 列上挂：起始字节
    item->setData(0,Qt::UserRole+1,len); // 第 0 列上挂：字节数

    return item;
}

// 把"包内第几字节"换算成十六进制视图里的第几个字符
// 每行长这样：
//   0000  ff ff ff ff ff ff 11 22  33 44 55 66 08 06 00 01  ......."3DUf....
//   └6个字符┘└─每字节3个字符─┘        └第9个字节前面多一个空格
static int hexPosOfByte(const QTextDocument *doc,int byteIndex){
    const int line=byteIndex/16; // 在第几行
    const int col=byteIndex %16; // 行内第几个字节
    if(line>=doc->blockCount()) // 越界（正常不会发生）
        return -1;
    // 行首 6 个字符（"0000  "）+ 每字节 3 个字符 + 第 9 个字节起多一个空格
    const int x=6+col*3+(col>=8?1:0);
    // findBlockByNumber(line).position() = 这一行第一个字符在整个文本里的位置
    return doc->findBlockByNumber(line).position()+x;
}

// 9.4：把"应用名"翻译成 BPF 能懂的写法（BPF 只认协议和端口，不认 dns/http）
static QString normalizeFilter(QString f)
{
    f=f.trimmed().toLower();

    if(f==QLatin1String("dns"))   return QStringLiteral("port 53");
    if(f==QLatin1String("http"))  return QStringLiteral("tcp port 80");
    if(f==QLatin1String("https")) return QStringLiteral("tcp port 443");
    if(f==QLatin1String("dhcp"))  return QStringLiteral("udp port 67 or udp port 68");
    if(f==QLatin1String("ssh"))   return QStringLiteral("tcp port 22");

    return f;   // 其余原样（tcp / udp / icmp / arp / ip / port 80 / host 1.2.3.4 …）
}

Widget::Widget(QWidget *parent)
    : QWidget(parent)
{    
    // ★ 必须注册：PacketBatch 要跨线程用信号传，不注册 Qt 会悄悄把这个信号丢掉
    //   现象就是"抓到了包、统计也在涨，但表格一行都没有"
    qRegisterMetaType<PacketBatch>("PacketBatch");

    resize(1000,420);
    setWindowTitle(QStringLiteral("MyPktView"));
    setAcceptDrops(true);   // 8.3 允许把文件拖进窗口（不写这行收不到拖拽）

    m_label =new QLabel(this);
    // 标签只占一行高，别被布局拉伸（不写这行，窗口拉大时标签会变成一大块空白）
    m_label->setSizePolicy(QSizePolicy::Preferred,QSizePolicy::Fixed);

    m_label->setText(QStringLiteral("正在读取...."));

    m_table=new QTableWidget(this);

    m_table->setColumnCount(6); //要6列
    m_table->setHorizontalHeaderLabels(QStringList()
                                       <<QStringLiteral("序号")
                                       <<QStringLiteral("时间(秒)")
                                       <<QStringLiteral("长度(字节)")
                                       <<QStringLiteral("源地址")
                                       <<QStringLiteral("目的地址")
                                       <<QStringLiteral("协议")
                                       );

    // 隐藏最左边那列行号（1,2,3… 是自动的，不好看） vertical：垂直的
    m_table->verticalHeader()->setVisible(false);

    // ---- 8.4 性能：固定列宽 + 关掉自动换行 ----
    // 为什么不用 resizeColumnsToContents()：它要按内容算每列宽度，包一多就慢
    // 这里把 4 列写死宽度，源地址/目的地址两列让它自己拉伸填满剩余空间
    m_table->setWordWrap(false);      // 不自动换行：少一堆排版计算
    m_table->setColumnWidth(0,60);    // 序号
    m_table->setColumnWidth(1,170);   // 时间(秒)
    m_table->setColumnWidth(2,90);    // 长度(字节)
    m_table->setColumnWidth(5,90);    // 协议
    m_table->horizontalHeader()->setSectionResizeMode(3,QHeaderView::Stretch); // 源地址
    m_table->horizontalHeader()->setSectionResizeMode(4,QHeaderView::Stretch); // 目的地址

    // 禁止用户双击改内容
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);

    // 点一下选中整行
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);

    // 右边：协议分层树
    m_tree=new QTreeWidget(this);
    m_tree->setColumnCount(2); // 两列：字段 / 值
    m_tree->setHeaderLabels(QStringList()
                            <<QStringLiteral("字段")<<QStringLiteral("值"));
    m_tree->header()->setStretchLastSection(true); // 表头最后一列自动拉伸，填满剩余空间

    // 右下角：十六进制视图
    m_hex=new QPlainTextEdit(this);
    m_hex->setReadOnly(true); // 只给看不给改
    // 必须用等宽字体：每个字符一样宽，字节才能排成整齐的格子（用默认字体就歪了）
    m_hex->setFont(QFont(QStringLiteral("Courier New"),9));
    // 不允许自动换行：一行太长就横向滚动；换行了就不好读了
    m_hex->setLineWrapMode(QPlainTextEdit::NoWrap);
    // 还没点表格时先给句提示，不然一片空白不知道是干嘛的
    m_hex->setPlainText(QStringLiteral("点击左边的表格，这里显示这个包的原始字节"));

    // 右边再上下分栏：上面协议树，下面十六进制
    // Qt::Vertical = 上下分（原来那个Horizontal是水平分，左右分）
    QSplitter *rightSplitter=new QSplitter(Qt::Vertical,this);
    rightSplitter->addWidget(m_tree);
    rightSplitter->addWidget(m_hex);
    rightSplitter->setStretchFactor(0,3); // 上面那半占 3 份高
    rightSplitter->setStretchFactor(1,2); // 下面那半占 2 份高

    // 左右分栏-水平模式（中间的竖线可以拖动）
    QSplitter *splitter=new QSplitter(Qt::Horizontal,this);
    splitter->addWidget(m_table);
    splitter->addWidget(rightSplitter); // ← 现在右边放的是"树 + 十六进制"整块
    splitter->setStretchFactor(0,3); // 左边占 3 份宽,0代表左
    splitter->setStretchFactor(1,2); // 右边占 2 份宽,1代表右

    // ---- 8.3 顶部工具条：打开文件按钮 ----
    m_openBtn=new QPushButton(QStringLiteral("打开文件"),this);

    // 9.1：网卡下拉框
    m_devBox=new QComboBox(this);
    m_devBox->setMinimumWidth(300);

    // 9.4：过滤表达式输入框（BPF 语法，可留空）
    m_filterEdit=new QLineEdit(this);
    m_filterEdit->setPlaceholderText(
                QStringLiteral("过滤，可留空：tcp / port 53 / host 8.8.8.8（也可填 dns http https dhcp）"));

    // 9.3：开始/停止抓包按钮
    m_capBtn=new QPushButton(QStringLiteral("开始抓包"),this);

    QHBoxLayout *topBar=new QHBoxLayout;
    topBar->addWidget(m_openBtn);
    topBar->addWidget(m_devBox,2);
    topBar->addWidget(m_filterEdit,2);
    topBar->addWidget(m_capBtn);
    topBar->addStretch(1);

    // 布局：不放进布局的控件会贴在左上角、还可能被别的控件盖住
    QVBoxLayout *layout=new QVBoxLayout(this);
    layout->addLayout(topBar);      // 第 1 行：打开文件按钮
    layout->addWidget(m_label);     // 第 2 行：提示文字
    layout->addWidget(splitter, 1); // 第 3 行：表格 + 右边 —— 最后的 1 = 让它吃掉所有剩余高度

    // ============ 信号槽：把"点表格"接到"onTableClicked" ============
    // connect(谁发信号, 发什么信号, 谁来处理, 处理函数)
    //   m_table                  —— 发信号的控件（表格）
    //   &QTableWidget::cellClicked —— 发什么信号（某个单元格被点击）
    //   this                     —— 谁来处理（当前窗口）
    //   &Widget::onTableClicked  —— 用哪个函数处理
    connect(m_table,&QTableWidget::cellClicked,this,&Widget::onTableClicked);

    // 树上某一项被点击 → onTreeClicked（第 7-2 步加的）
    connect(m_tree,&QTreeWidget::itemClicked,this,&Widget::onTreeClicked);

    // 8.3：点"打开文件" → 弹对话框选文件
    connect(m_openBtn,&QPushButton::clicked,this,&Widget::onOpenFile);

    // 9.3：点"开始抓包" → onToggleCapture
    connect(m_capBtn,&QPushButton::clicked,this,&Widget::onToggleCapture);

    // 9.4：抓包过程中改过滤 + 回车 → 立刻生效（不用停止再开始）
    connect(m_filterEdit,&QLineEdit::returnPressed,this,[this]{
        const QString raw=m_filterEdit->text().trimmed().toLower();
        const QString filter=normalizeFilter(raw);

        if(!m_live||!m_worker){
            m_label->setText(QStringLiteral("还没在抓包：先点开始抓包，过滤才会生效"));
            return;
        }

        m_worker->setFilter(filter);   // 采集线程会自己 pcap_setfilter

        // 把真实写法显示出来：别让简写翻译藏住 BPF 语法
        if(filter==raw)
            m_label->setText(filter.isEmpty()
                             ? QStringLiteral("过滤已清空（抓全部包）")
                             : QStringLiteral("过滤已生效：%1（表格不再加行=在过滤；没有新包=暂时没有匹配流量）")
                               .arg(filter));
        else
            m_label->setText(QStringLiteral("过滤已生效：%1 —— 你填的 %2 是简写，BPF 真实写法是 %1；"
                                            "没有新包=暂时没有匹配流量")
                             .arg(filter,raw));
    });

    // 启动时读样例文件（"打开文件"和以后的实时抓包都走 loadPcap）
    loadPcap(QStringLiteral(PCAP_SAMPLE_DIR "/sample.pcap"));

    fillDeviceList();   // 9.1 把网卡填进下拉框
}

// 清空表格和数据（打开新文件 / 重新抓包之前调用）
void Widget::resetData()
{
    m_table->setRowCount(0);   // 连行带格子一起清
    m_packetStarts.clear();
    m_packetLens.clear();
    m_data.clear();
    m_tree->clear();
    m_hex->setPlainText(QStringLiteral("点击左边的表格，这里显示这个包的原始字节"));
}

// 打开并解析一个 pcap 文件：读文件 → 判断字节序 → 扫所有包 → 填表格
// 成功返回 true；失败返回 false（失败原因直接显示在顶部 label 上）
bool Widget::loadPcap(const QString &path)
{
    QFile file(path);
    // QIODevice::ReadOnly = 只读模式
    if(!file.open(QIODevice::ReadOnly)){
        m_label->setText(QStringLiteral("打不开文件：")+path);
        return false;
    }

    resetData();   // 先清空上一次的内容（不然打开第二个文件会叠在一起）

    // readAll()：把整个文件读进内存
    m_data=file.readAll();
    const QByteArray &data=m_data;   // data 只是别名，下面代码不用改

    if(data.size()<24){
        m_label->setText(QStringLiteral("文件太小，不是有效的pcap文件"));
        return false;
    }

    // 判断字节序 + 读版本号
    const unsigned char m0=static_cast<unsigned char>(data.at(0));
    const unsigned char m1=static_cast<unsigned char>(data.at(1));

    if(m0==0xd4&&m1==0xc3)
        m_littleEndian=true;   // 魔数0xD4C3 → 小端
    else if(m0==0xa1&&m1==0xb2)
        m_littleEndian=false;  // 魔数0xA1B2 → 大端
    else{
        m_label->setText(QStringLiteral("这不是pcap文件（pcapng 暂不支持）"));
        return false;
    }
    const bool littleEndian=m_littleEndian;

    // pcap文件头：偏移4 = 主版本号、偏移6 = 次版本号，各占2字节
    const quint16 major=readU16(data,4,littleEndian);
    const quint16 minor=readU16(data,6,littleEndian);

    // 一次性填表：先关掉刷新，填完再开（大文件不卡的关键之一）
    m_table->setUpdatesEnabled(false);

    // 读一个包 → 填一行表格
    int row=0;        // 已经填到第几行
    int offset=24;    // 24 = 跳过文件头
    while(offset+16<=data.size()){
        // 记录头 16 字节：秒(4) 微秒(4) 长度(4) 原始长度(4)
        const quint32 sec=readU32(data,offset,littleEndian);
        const quint32 usec=readU32(data,offset+4,littleEndian);
        const quint32 len=readU32(data,offset+8,littleEndian);

        offset+=16;   // 跳过记录头

        if(len==0||offset+static_cast<int>(len)>data.size())
            break;

        m_packetStarts<<offset;               // 包数据从哪开始
        m_packetLens<<static_cast<int>(len);  // 这个包多长

        m_table->insertRow(row);
        fillRow(row, offset, static_cast<int>(len),
                qint64(sec)*1000000 + qint64(usec));

        offset+=static_cast<int>(len); // 跳过这个包的数据，到下一个包
        ++row;
    }

    m_table->setUpdatesEnabled(true);

    // 版本号和包数显示到 label
    m_label->setText(QStringLiteral("pcap版本%1.%2，文件里共有%3个包")
            .arg(major).arg(minor).arg(row));
    return true;
}

// 9.1：枚举网卡，每项显示"描述 [设备名]"，设备名存进 itemData 后面抓包要用
void Widget::fillDeviceList()
{
    char errbuf[PCAP_ERRBUF_SIZE]={0};
    pcap_if_t *devs=nullptr;

    // pcap_findalldevs：把系统里所有网络接口列出来（含虚拟机/回环那些）
    if(pcap_findalldevs(&devs,errbuf)!=0){
        m_devBox->addItem(QStringLiteral("未找到网卡（Npcap 没装好？）"));
        return;
    }

    for(pcap_if_t *d=devs;d;d=d->next){
        // d->name 是设备名（\Device\NPF_{GUID}），d->description 是人类可读的描述
        const QString name=QString::fromLocal8Bit(d->name);
        const QString desc=d->description?QString::fromLocal8Bit(d->description):name;

        // addItem(显示的文字, 额外数据)：额外数据存进 itemData，抓包时用 currentData() 取
        m_devBox->addItem(QStringLiteral("%1  [%2]").arg(desc,name),name);
    }

    pcap_freealldevs(devs);   // ★ 用完必须释放，不然内存漏

    if(m_devBox->count()==0){
        m_devBox->addItem(QStringLiteral("未找到网卡"));
        return;
    }

    // 9.1：默认选中"真实网卡"，跳过下面这些虚拟/伪接口
    static const char *kVirtual[]={"WAN Miniport","VMware","Hyper-V","Bluetooth",
                                   "Wi-Fi Direct","loopback","Npcap"};
    for(int i=0;i<m_devBox->count();++i){
        const QString t=m_devBox->itemText(i);
        bool isVirtual=false;
        for(const char *kw:kVirtual){
            if(t.contains(QLatin1String(kw),Qt::CaseInsensitive)){
                isVirtual=true;
                break;
            }
        }
        if(!isVirtual){
            m_devBox->setCurrentIndex(i);
            break;
        }
    }
}

// 9.3：开始 / 停止抓包
void Widget::onToggleCapture()
{
    if(!m_live){
        // 选中的网卡名藏在 itemData 里（9.1 存进去的）
        const QString dev=m_devBox->currentData().toString();
        if(dev.isEmpty()){
            m_label->setText(QStringLiteral("没有可用网卡：先看下拉框里有没有网卡"));
            return;
        }

        resetData();
        m_captured=0;

        // ---- 建线程 + 把 worker 挪进线程 ----
        m_capThread=new QThread(this);
        m_worker=new CaptureWorker;      // ★ 不给父对象！moveToThread 要求它没有父对象
        m_worker->moveToThread(m_capThread);

        const QString raw=m_filterEdit->text().trimmed().toLower();
        const QString filter=normalizeFilter(raw);

        // ---- 线程一启动，就在子线程里进抓包循环（start 是阻塞的，直到 stop 才返回）----
        connect(m_capThread,&QThread::started,m_worker,[this,dev,filter]{
            m_worker->start(dev,filter);
        });

        // ---- worker 的信号 → 界面线程的槽（跨线程自动排队，安全）----
        connect(m_worker,&CaptureWorker::batchReady,this,&Widget::onBatch);
        connect(m_worker,&CaptureWorker::stats,this,&Widget::onStats);
        connect(m_worker,&CaptureWorker::error,this,[this](const QString &msg){
            // 出错（网卡打不开 / 过滤表达式错）→ 把界面恢复成"没在抓"
            if(m_live){
                m_worker->stop();
                m_capThread->quit();
                m_capThread->wait(2000);
                m_capThread->deleteLater();
                m_capThread=nullptr;
                m_worker=nullptr;
                m_live=false;
                m_capBtn->setText(QStringLiteral("开始抓包"));
            }
            m_label->setText(msg);
        });
        connect(m_capThread,&QThread::finished,m_worker,&QObject::deleteLater);

        m_capThread->start();

        m_live=true;
        m_capBtn->setText(QStringLiteral("停止抓包"));
        // 把当前生效的过滤条件显示出来（简写的话把 BPF 真实写法也讲清楚）
        if(filter.isEmpty())
            m_label->setText(QStringLiteral("抓包中…（未设过滤，抓全部）"));
        else if(filter==raw)
            m_label->setText(QStringLiteral("抓包中…（过滤：%1）").arg(filter));
        else
            m_label->setText(QStringLiteral("抓包中…（过滤：%1 —— 你填的 %2 是简写）")
                             .arg(filter,raw));
    }else{
        // ---- 停止：顺序不能反 ----
        m_worker->stop();          // ① 告诉线程"别抓了"（它每 200ms 检查一次）
        m_capThread->quit();       // ② 让线程的事件循环退出
        m_capThread->wait(2000);   // ③ 等它真的退出（最多等 2 秒）

        m_capThread->deleteLater();
        m_capThread=nullptr;
        m_worker=nullptr;
        m_live=false;

        m_capBtn->setText(QStringLiteral("开始抓包"));
        m_label->setText(QStringLiteral("已停止，共 %1 个包").arg(m_captured));
    }
}

// 9.3：收到一批实时包 → ★ 追加进 m_data，解析代码一行都不用改
void Widget::onBatch(const PacketBatch &b)
{
    if(b.lens.isEmpty())
        return;

    if(m_data.size()>m_maxBytes){
        m_label->setText(QStringLiteral("缓存已达 200MB 上限，请停止后重新开始"));
        return;
    }

    const int base=m_data.size();    // 这批包从 m_data 的第几字节开始
    m_data.append(b.blob);

    m_table->setUpdatesEnabled(false);   // 整批一起插，界面才不会假死

    for(int i=0;i<b.lens.size();++i){
        const int start=base+b.starts.at(i);
        const int len=b.lens.at(i);

        m_packetStarts<<start;
        m_packetLens<<len;
        ++m_captured;

        if(m_table->rowCount()>=kMaxRows)   // 行数封顶，别让表格无限膨胀
            continue;

        const int row=m_table->rowCount();
        m_table->insertRow(row);
        fillRow(row,start,len,b.tss.at(i));   // ← 8.1 抽的那个函数，这里又用了一次
    }

    m_table->setUpdatesEnabled(true);
    m_table->scrollToBottom();

    // 停止瞬间可能还有最后一批包进来：把标签也同步一下
    if(!m_live)
        m_label->setText(QStringLiteral("已停止，共 %1 个包").arg(m_captured));
}

// 9.3：每秒统计（抓了多少、驱动丢了多少）
void Widget::onStats(quint64 total,quint64 drop)
{
    if(!m_live)     // 停止后迟到的统计，别覆盖"已停止"的标签
        return;

    const double rate=total?drop*100.0/double(total):0.0;
    m_label->setText(QStringLiteral("已抓 %1 包，驱动丢包 %2 个（丢包率 %3%）")
                     .arg(total).arg(drop).arg(rate,0,'f',2));
}

// 8.3：点"打开文件"按钮 → 弹系统对话框 → 用选中的路径调 loadPcap
void Widget::onOpenFile()
{
    // getOpenFileName 返回用户选的路径；点"取消"时返回空字符串
    const QString path=QFileDialog::getOpenFileName(
                this,
                QStringLiteral("打开 pcap 文件"),
                QString(),   // 起始目录：留空 = 由 Qt 决定（一般是上次用过的目录）
                QStringLiteral("抓包文件 (*.pcap *.cap);;所有文件 (*.*)"));

    if(!path.isEmpty())
        loadPcap(path);   // ← 同一个 loadPcap，这次读的是用户选的文件
}

// 8.3：有东西被拖到窗口上 → 告诉系统"我接受"
void Widget::dragEnterEvent(QDragEnterEvent *e)
{
    // 拖进来的是"文件/链接"才接受（hasUrls）
    if(e->mimeData()->hasUrls())
        e->acceptProposedAction();
}

// 8.3：文件在窗口里松手 → 取第一个文件的本地路径 → loadPcap
void Widget::dropEvent(QDropEvent *e)
{
    const QList<QUrl> urls=e->mimeData()->urls();
    if(urls.isEmpty())
        return;

    // toLocalFile()：把 file:///E:/xxx.pcap 这种 URL 转成 E:/xxx.pcap
    loadPcap(urls.first().toLocalFile());
}

// 填一行摘要：序号 / 时间 / 长度 / 源地址 / 目的地址 / 协议
// 注意：start、len 都是【文件偏移】，和 m_packetStarts / m_packetLens 里存的值一致
void Widget::fillRow(int row, int start, int len, qint64 tsUs)
{
    m_table->setItem(row,0,new QTableWidgetItem(QString::number(row+1))); // 序号
    m_table->setItem(row,1,new QTableWidgetItem(
                         QString::number(tsUs/1000000.0,'f',6))); // 时间(秒)
    m_table->setItem(row,2,new QTableWidgetItem(QString::number(len))); // 长度

    // 防御：连以太网头都不够 / 越界，就不填后三列
    if(start<0||start+len>m_data.size()||len<14)
        return;

    const int ethStart=start;
    const QString dstMac=macToString(m_data,ethStart); // 偏移 0：目的 MAC
    const QString srcMac=macToString(m_data,ethStart+6); // 偏移 6：源 MAC

    // 以太网"类型"字段（偏移 12，占 2 字节）
    //   ⚠️ 传 false：包里面的字段是大端（网络字节序）
    const quint16 ethType=readU16(m_data,ethStart+12,false);

    // 先默认显示 MAC / 协议未知
    QString srcText=srcMac;
    QString dstText=dstMac;
    QString protoText=QStringLiteral("其他");

    // 如果是 IPv4（类型=0x0800），再往下挖一层，改成显示 IP
    if(ethType==0x0800&&len>=34){ // 14(以太网头) + 20(IP头) = 34
        const int ipStart=ethStart+14;
        srcText=ipv4ToString(m_data,ipStart+12);
        dstText=ipv4ToString(m_data,ipStart+16);

        // IP 头偏移 9 的"协议号"：6=TCP、17=UDP、1=ICMP
        const int ipProto=static_cast<unsigned char>(m_data.at(ipStart+9));
        if(ipProto==6)
            protoText=QStringLiteral("TCP");
        else if(ipProto==17)
            protoText=QStringLiteral("UDP");
        else if(ipProto==1)
            protoText=QStringLiteral("ICMP");
        else
            protoText=QStringLiteral("IP %1").arg(ipProto);

        // TCP / UDP 有端口，读出来接到地址后面
        if(ipProto==6||ipProto==17){
            // IP 首部长度不是固定的 20 字节！
            // 它写在 IP 头的第 1 个字节的"低 4 位"里，单位是 4 字节：
            //   & 0x0F  = 取低 4 位（按位与）
            //   再 × 4  = 换算成字节数（通常是 20）(4 字节为单位)
            const int ipHeaderLen=
                    (static_cast<unsigned char>(m_data.at(ipStart))&0x0F)*4;
            const int transStart=ipStart+ipHeaderLen;

            if(transStart+4<=m_data.size()){
                const quint16 srcPort=readU16(m_data,transStart,false); // 源端口
                const quint16 dstPort=readU16(m_data,transStart+2,false); // 目的端口
                srcText+=QStringLiteral(":%1").arg(srcPort);
                dstText+=QStringLiteral(":%1").arg(dstPort);
            }
        }
    }else if(ethType==0x0806){
        protoText=QStringLiteral("ARP");
    }else{
        protoText=QString("0x%1").arg(ethType,4,16,QLatin1Char('0'));
    }

    m_table->setItem(row,3,new QTableWidgetItem(srcText)); // 源地址
    m_table->setItem(row,4,new QTableWidgetItem(dstText)); // 目的地址
    m_table->setItem(row,5,new QTableWidgetItem(protoText)); // 协议
}


void Widget::onTableClicked(int row)
{
    // 先清空树（每次点击都重新填）
    m_tree->clear();

    // 越界保护（万一row不对）
    if(row<0||row>=m_packetStarts.size()){
        return ;
    }

    // ★ 关键：第 row 个包的"包数据"从文件的第几字节开始
    //   这就是 5.1 里那句 m_packetStarts << offset; 存下来的东西
    const int pktStart=m_packetStarts.at(row);


    // ================= 第 1 层：以太网 II =================
    // 顶层节点（挂在树上）
    // QTreeWidgetItem(父节点, 每一列的文字)
    QTreeWidgetItem *ethItem=new QTreeWidgetItem(m_tree,QStringList()<<QStringLiteral("以太网II"));
    ethItem->setExpanded(true); // 默认展开

    const QString dstMac=macToString(m_data,pktStart);
    const QString srcMac=macToString(m_data,pktStart+6);

    // 子节点（挂在 ethItem 下面），两列：字段名 / 值
    // 最后两个参数 = 这个字段在包里从第几字节开始、占几个字节（高亮要用）
    addField(ethItem,QStringLiteral("源 MAC"),
             srcMac,6,6);
    addField(ethItem,QStringLiteral("目的 MAC"),
             dstMac,0,6);

    // 类型字段（偏移 12，2 字节，大端）
    const quint16 ethType=readU16(m_data,pktStart+12,false);
    QString typeText;
    if(ethType==0x0800)
        typeText=QStringLiteral("0x0800(IPv4)");
    else if(ethType==0x0806)
        typeText=QStringLiteral("0x0806(ARP)");
    else
        // 如果以太网类型不是 IPv4，也不是 ARP，就直接把原始十六进制数值展示出来
        typeText=QString("0x%1").arg(ethType,4,16,QLatin1Char('0'));

    addField(ethItem,QStringLiteral("类型"),typeText,12,2);

    // ================= 第 2 层：IPv4 =================
    // ① 先算出"这一包有多长"
    const int pktLen = m_packetLens.at(row);

    // 把整个包的字节填进右下角的十六进制视图
    // pktLen 是这个包的长度，从 pktStart 开始显示这么多字节
    // static_cast<int> 是因为 hexDump 要 int，而 pktLen 是 quint32（无符号）
    m_hex->setPlainText(hexDump(m_data,pktStart,static_cast<int>(pktLen)));
    m_hex->verticalScrollBar()->setValue(0); // 滚动条回到最上面（不然点新包还停在旧位置）

    // ② 只有"这个包是以太网里的 IPv4"才继续往下解析
    // 34 = 以太网头 14 + IP 头最小 20（比这短就不可能是完整 IPv4）
    if(ethType==0x0800&&pktLen>=34){
        const int ipStart=pktStart+14; // IP头从以太网（14字节）之后开始

        // ③ 建"IPv4"这个顶层节点，挂在树上
        QTreeWidgetItem *ipItem=new QTreeWidgetItem(m_tree);
        ipItem->setText(0,QStringLiteral("IPv4"));
        ipItem->setExpanded(true);

        // ④ 先把这一层要显示的字段都读出来
        //    IP 头第 1 个字节：高 4 位 = 版本，低 4 位 = 首部长度÷4
        //    & 0x0F 取出低 4 位，再 ×4 才是字节数（通常是 20）
        const int ipHeaderLen=(static_cast<unsigned char>(m_data.at(ipStart))&0x0F)*4;

        // 偏移2：总长度（2字节，大端)
        const quint16 totalLen=readU16(m_data,ipStart+2,false);

        // 偏移 8：TTL（1 字节）
        const int ttl=static_cast<unsigned char>(m_data.at(ipStart+8));

        // 偏移 9：协议号（1 字节）：6=TCP、17=UDP、1=ICMP
        const int ipProto=static_cast<unsigned char>(m_data.at(ipStart+9));

        // 偏移 12：源 IP  偏移 16：目的 IP
        const QString srcText=ipv4ToString(m_data,ipStart+12);
        const QString dstText=ipv4ToString(m_data,ipStart+16);

        // 把协议号变成文字
        QString protoText;
        if(ipProto==6) protoText=QStringLiteral("6(TCP)");
        else if(ipProto==17) protoText=QStringLiteral("17(UDP)");
        else if(ipProto==1) protoText=QStringLiteral("1(ICMP)");
        else protoText=QString::number(ipProto);

        // addField 的最后两个参数 = 包内偏移 和 字节数
        // IP 头从包内第 14 字节开始（以太网头 14 字节），所以包内偏移 = 14 + IP头内偏移
        addField(ipItem, QStringLiteral("版本"),     QStringLiteral("4"),                 14, 1);
        addField(ipItem, QStringLiteral("首部长度"), QString("%1 字节").arg(ipHeaderLen), 14, 1);
        addField(ipItem, QStringLiteral("总长度"),   QString("%1 字节").arg(totalLen),    16, 2);
        addField(ipItem, QStringLiteral("TTL"),      QString::number(ttl),                22, 1);
        addField(ipItem, QStringLiteral("协议"),     protoText,                           23, 1);
        addField(ipItem, QStringLiteral("源 IP"),    ipv4ToString(m_data, ipStart + 12),  26, 4);
        addField(ipItem, QStringLiteral("目的 IP"),  ipv4ToString(m_data, ipStart + 16),  30, 4);


        // ================= 第 3 层：TCP / UDP =================
        const int tranStart=ipStart+ipHeaderLen;

        // 只有 TCP(6) 和 UDP(17) 才有端口
        if(ipProto==6||ipProto==17){
            QTreeWidgetItem *transItem=new QTreeWidgetItem(m_tree);
            transItem->setText(0,ipProto==6?QStringLiteral("TCP"):QStringLiteral("UDP"));
            transItem->setExpanded(true);


            // 端口在传输层头的最前面：偏移 0 和偏移 2，各 2 字节（大端）
            const quint16 srcPort=readU16(m_data,tranStart,false);
            const quint16 dstPort=readU16(m_data,tranStart+2,false);

            // 传输层从包内第几字节开始 = 14(以太网头) + IP 头长度
            const int tranRel = 14 + ipHeaderLen;

            addField(transItem, QStringLiteral("源端口"),
                     QString::number(srcPort), tranRel, 2);
            addField(transItem, QStringLiteral("目的端口"),
                     QString::number(dstPort), tranRel + 2, 2);

            // TCP 还有更多字段（UDP 没有这些）
            if(ipProto==6){
                // TCP额外校验：至少15字节
                if(tranStart + 15 <= m_data.size()){
                    // 偏移 4：序号（4 字节，大端）
                    const quint32 seq = readU32(m_data, tranStart + 4, false);

                    // 偏移 12：2 字节 = 数据偏移(高4位) + 保留(3位) + NS(1位) + 标志位(低8位)
                    // & 0x00FF 只留低 8 位，正好是 8 个经典标志
                    const quint16 flags = readU16(m_data, tranStart + 12, false) & 0x00FF;

                    // 偏移 14：窗口大小（2 字节）
                    const quint16 window = readU16(m_data, tranStart + 14, false);

                    // 标志位：一个 bit 表示一个标志，用 & 逐位检查
                    QStringList flagNames;                                      // 装"这一包有哪些标志"
                    if (flags & 0x01) flagNames << QStringLiteral("FIN");       // 第 0 位
                    if (flags & 0x02) flagNames << QStringLiteral("SYN");       // 第 1 位
                    if (flags & 0x04) flagNames << QStringLiteral("RST");       // 第 2 位
                    if (flags & 0x08) flagNames << QStringLiteral("PSH");       // 第 3 位
                    if (flags & 0x10) flagNames << QStringLiteral("ACK");       // 第 4 位
                    if (flags & 0x20) flagNames << QStringLiteral("URG");       // 第 5 位

                    addField(transItem, QStringLiteral("序号"),
                             QString::number(seq), tranRel + 4, 4);
                    addField(transItem, QStringLiteral("标志位"),
                             flagNames.join(QStringLiteral(", ")), tranRel + 12, 2);
                    addField(transItem, QStringLiteral("窗口大小"),
                             QString::number(window), tranRel + 14, 2);
                }
            }


            // ================= 第 4 层：DNS =================
            // DNS 跑在 UDP 上，端口 53
            // DNS 查询（客户端 → DNS 服务器）||DNS 应答（DNS 服务器 → 客户端)
            if(ipProto==17&&(srcPort==53||dstPort==53)){
                // UDP 头是 8 字节（源端口2 目的端口2 长度2 校验和2）
                // UDP 头是 8 字节（源端口2 目的端口2 长度2 校验和2）
                const int dnsStart=tranStart+8;

                // DNS头部最少12字节
                if(dnsStart+12 <= m_data.size()){
                    QTreeWidgetItem *dnsItem=new QTreeWidgetItem(m_tree);
                    dnsItem->setText(0,QStringLiteral("DNS"));
                    dnsItem->setExpanded(true);

                    // DNS 头部 12 字节的排布：
                    //   偏移 0：事务 ID（2 字节）
                    //   偏移 2：标志（2 字节，最高位 = 0 查询 / 1 响应）
                    //   偏移 4：问题数（2 字节）
                    //   偏移 6：回答数（2 字节）
                    //   （偏移 8、10 是授权数、附加数，一般不用）
                    const quint16 txId    = readU16(m_data, dnsStart, false);       // 大端！
                    const quint16 flags   = readU16(m_data, dnsStart + 2, false);
                    const quint16 qdCount = readU16(m_data, dnsStart + 4, false);
                    const quint16 anCount = readU16(m_data, dnsStart + 6, false);

                    // 标志的最高位（bit15）是"这是查询还是响应"
                    //   0x8000 = 1000 0000 0000 0000 → & 之后非 0 就说明是"响应"
                    const QString typeText = (flags & 0x8000)
                            ? QStringLiteral("响应") : QStringLiteral("查询");

                    // DNS 报文从包内第几字节开始 = 14 + IP头长度 + 8(UDP头)
                    const int dnsRel = 14 + ipHeaderLen + 8;

                    addField(dnsItem, QStringLiteral("事务 ID"),
                             QString("0x%1").arg(txId, 4, 16, QLatin1Char('0')), dnsRel, 2);
                    addField(dnsItem, QStringLiteral("类型"),   typeText,                dnsRel + 2, 2);
                    addField(dnsItem, QStringLiteral("问题数"), QString::number(qdCount), dnsRel + 4, 2);
                    addField(dnsItem, QStringLiteral("回答数"), QString::number(anCount), dnsRel + 6, 2);

                    // DNS问题段，紧跟DNS头部之后，偏移12
                    //pos 用来接住"查询名结束后的位置"，下一步解析回答记录要用
                    int pos=0;
                    // 调用域名解析函数，得到域名，pos返回域名读完的位置
                    QString qname=dnsName(m_data,dnsStart+12,dnsStart,pos);

                    // 查询名从 dns+12 开始，到 pos 结束（pos 是 dnsName 带回来的）
                    // 所以长度 = pos - (dnsStart + 12)
                    addField(dnsItem, QStringLiteral("查询名"), qname,
                             dnsRel + 12, pos - (dnsStart + 12));

                    // pos 是域名结束位置，查询名后面还跟着 2 个字段，各占 2 字节，先跳过：
                    //   查询类型 QTYPE ：1 = A（要 IPv4 地址）
                    //   查询类   QCLASS：1 = IN（互联网
                    pos+=4;

                    // ================= 回答区 =================
                    // anCount：DNS头部读出的回答记录数量，可能有多条
                    for(int i=0;i<anCount;i++)
                    {
                        // 越界防御：一条回答记录最少也要 10 字节
                        // （名字 2(不一定)+ 类型 2 + 类 2 + TTL 4 + 数据长度 2，数据可能为 0）
                        if(pos+10>m_data.size())
                            // 这里能用 break，因为我们正在 for 循环里面（break 只能跳循环或 switch）
                            break;

                        int nameEnd=0; // 接住"这个名字结束后的位置"，后面找字段全靠它
                        // 回答记录开头是域名，大概率是压缩指针指向查询域名
                        const QString anName=dnsName(m_data,pos,dnsStart,nameEnd);

                        // 名字后面是固定的 10 个字节，挨个读出来：
                        //    类型(2) 类(2) TTL(4) 数据长度(2)
                        const quint16 anType  = readU16(m_data, nameEnd,     false); // 1 = A 记录
                        const quint16 anClass = readU16(m_data, nameEnd + 2, false); // 1 = IN
                        const quint32 anTtl   = readU32(m_data, nameEnd + 4, false); // 能缓存多少秒
                        const quint16 rdLen   = readU16(m_data, nameEnd + 8, false); // 数据长度：A = 4

                        // 真正的数据（A 记录里就是 IP）紧跟在固定 10 字节之后
                        const int rdStart=nameEnd+10;

                        // 建一个"回答 N"节点挂在 DNS 下面
                        QTreeWidgetItem *ansItem=new QTreeWidgetItem(dnsItem);
                        ansItem->setText(0,QStringLiteral("回答 %1").arg(i+1));
                        ansItem->setExpanded(true);

                        // 这条回答的名字：从 pos 开始，到 nameEnd 结束（都是文件偏移）
                        addField(ansItem, QStringLiteral("名字"), anName,
                                 pos - pktStart, nameEnd - pos);

                        // 类型/类：认识的那几个显示成文字，不认识的直接显示数字
                        // 三目运算符： 条件 ? 条件真时的值 : 条件假时的值
                        // 名字之后的固定 10 字节，包内偏移从 nameEnd 算起
                        const int ansRel = nameEnd - pktStart;

                        addField(ansItem, QStringLiteral("类型"),
                                 (anType == 1 ? QStringLiteral("A (1)") : QString::number(anType)),
                                 ansRel, 2);
                        addField(ansItem, QStringLiteral("类"),
                                 (anClass == 1 ? QStringLiteral("IN (1)") : QString::number(anClass)),
                                 ansRel + 2, 2);
                        addField(ansItem, QStringLiteral("TTL"),
                                 QString("%1 秒").arg(anTtl), ansRel + 4, 4);

                        //   A 记录的数据就是 4 个字节，正好是一个 IPv4 地址
                        //    先判断类型，是因为 DNS 还有很多别的类型（AAAA 是 IPv6、CNAME 是别名……），
                        //    它们的数据格式完全不一样，这一步只处理 A
                        if (anType == 1 && rdLen == 4)
                            addField(ansItem, QStringLiteral("地址"),
                                     ipv4ToString(m_data, rdStart), rdStart - pktStart, rdLen);
                        else
                            addField(ansItem, QStringLiteral("数据"),
                                     QStringLiteral("(类型 %1，暂不解析)").arg(anType),
                                     rdStart - pktStart, rdLen);

                        // rdStart + rdLen = 这条记录的结尾 = 下一条记录的"名字"开头
                        pos = rdStart + rdLen;
                    }
                }
            }
        }

    }

}

// 树节点点击槽函数：点击协议树条目，在hex窗口高亮对应字段
void Widget::onTreeClicked(QTreeWidgetItem *item, int column)
{
    // 信号自带column参数，表示点击的是第几列，本逻辑不需要，消除未使用参数警告
    Q_UNUSED(column);

    // 清空上一次所有高亮，防止多次点击叠加一堆高亮色块
    m_hex->setExtraSelections(QList<QTextEdit::ExtraSelection>());

    // 防御判断：item为空指针直接返回，避免崩溃
    if (!item)
        return;

    // 读取节点上保存的隐藏数据：包内起始偏移
    const QVariant vOff = item->data(0, Qt::UserRole);
    // 如果这个节点没有存储偏移信息（例如顶层标题节点：以太网II、IPv4），直接退出，不高亮
    if (!vOff.isValid())
        return;

    // 取出包内起始偏移、字段字节长度
    const int offset = vOff.toInt();                            // 字段在数据包内的起始字节编号
    const int len    = item->data(0, Qt::UserRole + 1).toInt(); // 该字段一共占多少字节

    // 存放所有高亮选区
    QList<QTextEdit::ExtraSelection> sels;
    // 保存第一个字节的光标，用来自动滚动页面，让高亮区域显示在窗口内
    QTextCursor firstCursor(m_hex->document());

    // 循环遍历字段的每一个数据包字节（字段有可能跨hex的两行，逐字节处理更安全）
    for (int b = offset; b < offset + len; ++b)
    {
        // 根据包内字节编号b，算出这个字节在hex文本中的全局字符起始下标
        const int p = hexPosOfByte(m_hex->document(), b);
        // p<0代表坐标越界，直接终止循环
        if (p < 0)
            break;

        // 创建高亮配置
        QTextEdit::ExtraSelection sel;
        sel.format.setBackground(QColor(255, 214, 0));   // 设置高亮背景：金黄色

        // 创建光标，选中2个十六进制字符（只高亮xx，不包含后面的空格）
        QTextCursor c(m_hex->document());
        c.setPosition(p);
        // KeepAnchor：固定起点，移动终点，选中 [p , p+2) 两个字符
        c.setPosition(p + 2, QTextCursor::KeepAnchor);

        sel.cursor = c;
        sels << sel;

        // 记录字段第一个字节的光标，用于自动滚动
        if (b == offset)
            firstCursor = c;
    }

    // 一次性渲染全部高亮选区
    m_hex->setExtraSelections(sels);
    // 移动光标，自动滚动视图，把高亮区域展示到可视窗口
    // 让视图滚到第一个字节那里 —— 但只放一个"插入点"，千万别留下"选中"状态！
    // 原因：如果传进去的光标带着选中（firstCursor 正好选着开头那 2 个字符），
    //       系统会把"选中底色"画在黄色上面。于是：
    //         · 4 个字节的字段：第 1 个字节被盖住，后面几个还看得见 → 看起来正常
    //         · 1 个字节的字段（版本/首部长度/TTL/协议）：整个都被盖住 → 一点黄色都看不见
    QTextCursor caret(m_hex->document());
    caret.setPosition(firstCursor.selectionStart());   // selectionStart = 开头那个字节的位置
    m_hex->setTextCursor(caret);
}


Widget::~Widget()
{
    // 9.3：关窗口时如果还在抓包，必须先让线程停下来
    //       （线程没退就析构 Widget，程序会崩）
    if(m_worker)
        m_worker->stop();
    if(m_capThread){
        m_capThread->quit();
        m_capThread->wait(2000);
    }
}
