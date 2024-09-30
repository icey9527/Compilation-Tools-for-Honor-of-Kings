--[[
9.13 v1.0 
修复修改操作码界面style问题 
优化获取寄存器逻辑
新增提前返回选项

9.15 v1.1
修复勾选获取寄存器输入框报错
调整映射地址处原代码顺序

9.18 v1.2
修复互动界面逻辑上的一些小漏洞
新增搜索方法名
获取寄存器值逻辑重构并支持获取全部寄存器
优化生成文件与载入文件 支持生成与载入其他模块头

9.19 v1.3
生成文件新增独立配置选项
暂时解决获取部分寄存器值闪退问题并NOP预留命令位置
修改操作码界面1新增选项 用NOP填充 断点 RET提前返回

9.21 v1.4
载入文件新增保存至列表选项
生成文件支持生成非汇编数值

9.24 v1.5
新增反查函数功能
载入模块偏移附带保存反查结果

9.30 v1.6
部分代码优化重构
新增反查字段功能
]]



function Set(address,flags,value) gg.setValues({{address = address,flags = flags,value = value}}) end
function BaVal(add, type) return gg.getValues({[1] = {address = add, flags = type}})[1]['value'] end
function BaAdd(add) return gg.getValues({[1] = {address = add, flags = 32}})[1]['value'] & 0xFFFFFFFFFF end
function toHex(number) return string.format("%X", number) end
function toDec(number) return string.format("%u", number) end
function clearResults() local a = gg.getResults(gg.getResultsCount()) gg.clearResults() return a end
function restoreResults(Tab) gg.loadResults(Tab) end
function setRanges(Ranges) local a = gg.getRanges() gg.setRanges(Ranges) return a end

function readUtf8String(addr)
    local str = {}
    local t = {}
    local i = 1
    local maxBytes = 128
    for i = 1, maxBytes do
        t[i] = {["address"] = addr + (i - 1), ["flags"] = 1}
    end
    local values = gg.getValues(t)
    for i, v in ipairs(values) do
        if v["value"] == 0 then
            break
        end
        str[i] = string.char(v["value"])
    end
    return table.concat(str)
end
function compareTables(t1, t2) return t1.offset < t2.offset end

function lib2cpp_port()
local il2cpp=gg.getRangesList("libil2cpp.so")
for y=1, 11 do
db=il2cpp[y]['start'] 
if BaVal(db+0x3b20684,4) == '-1447199747' then Port = y break end -- private Void parseCallbackString(String orginStr) { }  //  解析回调字符串 记得上面有update
end
if not Port then gg.alert('端口获取失败') os.exit() else return db, Port end
db = nil
end

function IfField(add)
return add > metadata.start and add < metadata["end"] and add
end
function FilterAdd(Tab)
local Tab,Tab_,Tab_n = gg.getValues(Tab),{},{}
for i, v in pairs(Tab) do
if v.value > 0x1000000000 and v.value < 0xFFFFFFFFFF then
table.insert(Tab_, {address = v.value + 16, flags = 32})
table.insert(Tab_n, i)
end
end
if #Tab_ < 1 then return end
local Tab_ = gg.getValues(Tab_)
for i, v in pairs(Tab_) do
if IfField(v.value) then return Tab[Tab_n[i]].address end
end
end
function GetFields(add)
    local Tab = {}
    for i = 0, 100 do
        local Fields = BaAdd(add + i * 32)
        local offset = BaVal(add + 24 + i * 32, 4)
        if not IfField(Fields) then break end
        table.insert(Tab, {Fields = readUtf8String(Fields), offset = offset})
    end
    return Tab
end
function pegging()
local Results = gg.getResults(gg.getResultsCount())
if #Results < 1 then gg.alert('搜索列表为空') return end
local range = gg.prompt({'反查范围[20;200]'}, {'0'}, {'number'})
if not range then return end
for k, v in pairs(Results) do
    local store_Tab,add = {}, nil
    for i = 0, range[1] do
       table.insert(store_Tab, {address = v.address - i * 4, flags = 32})
    end
    
local add = FilterAdd(store_Tab)

    if add then
        local addr = BaVal(add, 32)
        local adds = BaAdd(BaAdd(addr + 152))
        local class = readUtf8String(BaAdd(addr + 16))
        local method = readUtf8String(BaAdd(adds + 24))
        local GetFields_Start = BaAdd(addr + 128) + 32
        local Function = BaAdd(adds)
        local Fields = GetFields(GetFields_Start)

        local alert = '['..k..']\n类名：' .. class .. '\n方法名：' .. method
        table.sort(Fields, function(a, b) return compareTables(a, b) end)
        local save = {}
        for i, v in pairs(Fields) do
            table.insert(save, {address = add + v.offset, flags = 4, name = v.Fields..' 0x' .. toHex(v.offset)})
        end
        table.insert(save, {address = add, flags = 32, name = alert})
        table.insert(save, {address = Function, flags = 4, name = alert})
        gg.addListItems(save)
        gg.alert(alert .. '\n字段偏移：0x' .. string.format("%X", v.address - add) .. ' (' .. v.address - add .. ')\n其余字段与函数本体已保存至列表')
    else
    gg.alert('['..k..'] 未找到字段')   
    end
end
end

function bit(register_Tab)
local set_make,addsave = {},{}
local make = gg.allocatePage(gg.PROT_READ | gg.PROT_WRITE | gg.PROT_EXEC, 0)
if not register_Tab[2] then register_Tab[2] = 'X0' else
function W() for i = 0, 30 do local num = toHex(i * 4 + 0x300) table.insert(set_make, '~A8 STR W'..i..', [X16,#0x'..num..']') table.insert(addsave,  {address = make + tonumber('0x'..num), flags = 4, name =  '#'..num..'[W'..i..']值写出'}) end end
function X() for i = 0, 30 do local num = toHex(i * 8 + 0x500) table.insert(set_make, '~A8 STR X'..i..', [X16,#0x'..num..']') table.insert(addsave,  {address = make + tonumber('0x'..num), flags = 32, name =  '#'..num..'[X'..i..']值写出'}) end end
function S() for i = 0, 31 do local num = toHex(i * 4 + 0x700) table.insert(set_make, '~A8 STR S'..i..', [X16,#0x'..num..']') table.insert(addsave,  {address = make + tonumber('0x'..num), flags = 16, name =  '#'..num..'[S'..i..']值写出'}) end end
function D() for i = 0, 31 do local num = toHex(i * 8 + 0x900) table.insert(set_make, '~A8 STR D'..i..', [X16,#0x'..num..']') table.insert(addsave,  {address = make + tonumber('0x'..num), flags = 64, name =  '#'..num..'[D'..i..']值写出'}) end end
function A() W() X() S() D() end
local registers,register_pen,register_s = {'W','X','S','D','A'},false,{W,X,S,D,A}
for i, v in pairs(registers) do
if string.upper(register_Tab[2]) == v then 
register_pen = true register_s[i]() break end
end
if register_pen ~= true then register_Tab[2] = tostring(register_Tab[2]) table.insert(set_make, '~A8 STR '..register_Tab[2]..', [X16,#0x64]!') table.insert(addsave,  {address = make + 0x64, flags = 4, name = '#064['..register_Tab[2]..']值写出'}) end
end
local Tab = {}
for i = 0, 3 do
table.insert(Tab, {address = register_Tab[1] + i * 4, flags = 4}) 
end
local Tab = gg.getValues(Tab)
local choice = Get_ARM(Tab)
local save = {}
local add_make = {'~A8 LDR X16, [PC,#0x8]','~A8 BR X16',make}
local flag = 4
for i, v in pairs(add_make) do
if i == #add_make then flag = 32 end
table.insert(save, {address = register_Tab[1] + i * 4 - 4, value = v, flags = flag, name =  '[原地址#'..i..']'})
end
if register_Tab[4] == false then
for i, v in pairs(choice[2]) do
local value = nil
if string.find(v,'ADRP') then value = 'NOP' else value = v end
table.insert(set_make, '~A8 '..value)
end
end
local value = nil
local pen_Tab = {
                 {register_Tab[3],'B [PC,#0x0]'},
                 {register_Tab[4],'RET'},
                  }
for i, v in pairs(pen_Tab) do
if v[1] == true then value = v[2] else value = 'NOP' end
table.insert(set_make,'~A8 '..value)
end

if register_Tab[4] == false then
table.insert(set_make, '~A8 LDR X12, [PC,#0x8]')
table.insert(set_make, '~A8 BR X12')
table.insert(set_make, register_Tab[1] + 0x10)
end
local flag = 4
for i, v in pairs(set_make) do
if i == #set_make and register_Tab[3] ~= true  then flag = 32 end
table.insert(save, {address = make + i * 4 - 4, value = v, flags = flag, name =  '[映射地址#'..i..']'})
end
gg.addListItems(addsave)
gg.setValues(save)
if register_Tab[5] == true then gg.addListItems(save) end
register_Tab = nil
end

function load_inverse(address,m_offset)
local Results = clearResults()
local memory = setRanges(gg.REGION_C_ALLOC)
local result,range = {},0
local add = address
gg.searchNumber((add - range)..'~'..add,32)
local all = gg.getResults(gg.getResultsCount())
clearResults()
restoreResults(Results)
setRanges(memory)
if #all == 0 then return end
for _, v in ipairs(all) do
local method = BaAdd(v.address + 24)
if method and method ~= 0 and IfField(method) then
local type = BaVal(v.address -8, 4)
local offset_ = BaVal(v.address + 144, 32)
local type_Tab = {
['UInt64'] = 65535,
['void'] = 131071,
['private'] = 262143
}
for name, value in pairs(type_Tab) do
if type == value then type = name break end
end
table.insert(result, {
['class'] = readUtf8String(BaAdd(BaAdd(v.address + 32) + 16)),
['method'] = readUtf8String(method),
['type'] = type,
['offset'] = add - v.value,
['serial'] = i
})
end end 
local alert = ''
for i, v in pairs(result) do alert = alert..'类名：'..v.class..'\n方法名：'..v.method..'\n模块头偏移：'..string.upper(m_offset)..'\n类型：'..v.type end
return alert
end


function load_lib()
local sr = gg.prompt({'输入libil2cpp模块偏移\n支持使用逗号或分号隔开加载多个'},{''},{'text'}) if not sr or sr[1] == "" then return end
local cut = {}
local i = 0
for v in string.gmatch(sr[1], "[^,;]+") do
i = i + 1
table.insert(cut, { address = libil2cpp + v, flags = 4, name = load_inverse(libil2cpp + v, v)})
end

gg.addListItems(cut)
end

function call()
sr = gg.getSelectedListItems()
if not sr[1] then
sr = gg.prompt({'输入地址','输入寄存器名称\n输入W/X/S/D/A 可写出该类全部 其中A为所有类','B原地断点','RET提前返回','保存修改项'},{'','X0',false,false,false},{'text','text','checkbox','checkbox','checkbox'}) if not sr or sr[1]=='' then return end
if not string.sub(sr[1], 1, 2):lower():find('0x') then sr[1] = '0x'..sr[1] end
bit(sr)
else
local sr_ = gg.prompt({'共加载'..#sr..'个地址\n输入寄存器名称\n输入W/X/S/D/A 可写出该类全部 其中A为所有类','B原地断点','RET提前返回','保存修改项'},{'X0',false,false,false},{'text','checkbox','checkbox','checkbox'}) if not sr_ or sr_[1] == '' then return end
table.insert(sr_,1,sr[1]['address'])
for i = 1, #sr do
sr_[1] = sr[i]['address']
bit(sr_)
end
end
sr = nil
end

function insert(choice)
table.insert(choice[1],1,'共载入'..#choice[2]..'个操作码\n勾选此项修改时导出文件')
table.insert(choice[2],1,false)
table.insert(choice[3],1,'checkbox')
end

function remove(choice)
for i = 1, 3 do
table.remove(choice[i],1)
end
end
--[[
function creat(Tab)
local save = gg.prompt({'输入保存文件名称'}, {os.date('%Y%m%d%H%M%S')}, {'text'})
if not save or save[1] == '' then return end
io.open(save[1] .. '.lua', "w+"):write(tostring(Tab)):close()
gg.alert('生成完毕 >> 已保存至 '..save[1]..'.lua')
end
]]
function set_creat()
local dqlj=gg.getFile()
local dir = string.match(dqlj, "(.-)[^\\/]*$")
local set=gg.prompt({'载入文件:','保存至列表'},{dir,false},{'file','checkbox'})
   if set and set[1]:match(".+%.lua$") then
   local file=io.open(set[1],"r"):read("*a")
   local file_load = load('return '..file)
   if not file or not file_load then gg.alert('载入失败') return end
   local file = load('return '..file)()
   local set_,value = {},nil
   for k, _ in pairs(file) do 
   if k == 'libil2cpp.so' then module = libil2cpp else module = gg.getRangesList(k)[1]['start'] end 
   for i, v in pairs(file[k]) do
   if not v.offset or not v.value then gg.alert('载入失败') return end 
   if not string.find(v.value, "^%d+$") then value = '~A8 '..v.value else value = v.value end
   table.insert(set_, {address = module + v.offset, value = value, flags = 4}) 
   end end
   if #set_ < 1 then gg.alert('载入失败') return end
   gg.setValues(set_) gg.alert('成功修改'..#set_..'个值')
   if set[2] == true then gg.addListItems(set_) end
end
end

function disasm()
local sr = gg.getSelectedListItems()
if not sr[1] then gg.alert('未勾选项目') return end
local choice = Get_ARM(sr)
return choice
end

function give_disasm(Tab)
if not Tab or not Tab[1] then gg.alert('未勾选项目') return end
local arm_Text,arm_Tab = {},{}
if type(Tab[1].value) == 'number' then
for i, v in pairs(Tab) do
local ARM = string.match(gg.disasm(gg.ASM_ARM64, v.address,v.value), "([^;]*)")
if string.sub(ARM, 3, 3) ~= '' then
table.insert(arm_Tab, ARM) 
else
table.insert(arm_Tab, Tab[i].value) 
end
end
else
for i, v in pairs(Tab) do table.insert(arm_Tab, v.value) end
end
for i, v in pairs(Tab) do table.insert(arm_Text, v.address) end
return {arm_Text, arm_Tab}
end

function give_creat(Tab)
local choice,port_i,list = give_disasm(Tab),0,{}
if not choice then zt = 1 return end
for i=1,#choice[1] do
  for k,v in pairs(gg.getRangesList()) do
    if choice[1][i] >= v['start'] and choice[1][i] <= v['end'] then
    local name = v['internalName']:match('[^/]*$')
    if name == 'libil2cpp.so' then port_i = Port else port_i = 1 end
    if not list[name] then list[name] = {} end
      table.insert(list[name], {offset = "0x"..string.format("%X",choice[1][i] - v['start']), value = choice[2][i]})
    end
  end
end
local save = gg.prompt({'输入保存文件名称','独立配置'}, {os.date('%Y%m%d%H%M%S',false)}, {'text','checkbox'})
if not save or save[1] == '' then return end
if save[2] == true then write_Tab = "function BaVal(add, type) return gg.getValues({[1] = {address = add, flags = type}})[1]['value'] end  local il2cpp=gg.getRangesList('libil2cpp.so') for y=1, 11 do local db=il2cpp[y]['start'] if BaVal(db+0x38565f4,4) == '-1447199747' then Port = y break end end function set_ARM(Tab) local set_,value = {},nil for k, _ in pairs(Tab) do if k == 'libil2cpp.so' then module = gg.getRangesList('libil2cpp.so')[Port]['start'] else module = gg.getRangesList(k)[1]['start'] end for i, v in pairs(Tab[k]) do if not v.offset or not v.value then return end if not string.find(v.value, '^%d+$') then value = '~A8 '..v.value else value = v.value end table.insert(set_, {address = module + v.offset, value = value, flags = 4}) end end gg.setValues(set_) gg.alert('成功修改'..#set_..'个值') end\n\nlocal a = "..tostring(list).."\n\nset_ARM(a)" else write_Tab = tostring(list) end
io.open(save[1] .. '.lua', "w+"):write(write_Tab):close()
gg.alert('生成完毕 >> 已保存至 '..save[1]..'.lua')
write_Tab = nil
end

function copy(Tab)
if Tab[1] == false then table.remove(Tab,1) end
local copyer = table.concat(Tab, '\n')
gg.alert('复制以下操作码：\n\n'..copyer)
gg.copyText(copyer, true)
end

function Tools(Tab,style)
local mua = gg.alert('你的意思是？', '复制全部操作码', '切换编辑样式', '返回主页')
local mua_Tab = {function() copy(Tab) end,function() zt = style + 1 switch(style) end,function() zt = 1 return end}
if mua > 0 then mua_Tab[mua]() end
end

function switch(style)
if not style then local style_ = io.open('/sdcard/Android/style','r') if style_ then style = tonumber(style_:read("*a")) if style ~= 1 and style ~= 2 then style = 1 end else style = 1 end
else io.open('/sdcard/Android/style','w'):write(style) end
local style_Tab = {main,main_2}
style_Tab[style]()
end

function Get_ARM(addresses)
local arm_Text,arm_Tab,arm_Type = {},{},{}
for i, v in pairs(addresses) do
local ARM = string.match(gg.disasm(gg.ASM_ARM64, v.address,v.value), "([^;]*)")
if string.sub(ARM, 3, 3) ~= '' then
table.insert(arm_Text, '0x'..toHex(v.address))
table.insert(arm_Tab, ARM) 
table.insert(arm_Type, 'text')
end
end
return {arm_Text,arm_Tab,arm_Type}
end

function Method_Name_Search()
local sr = gg.prompt({'输入方法名'}, {''}, {'text'})
if not sr or sr[1] == '' then return end
local Results = clearResults()
local memory = setRanges(32|4|-2080296|16384)
gg.searchNumber(':'.. sr[1], 1)
local all = gg.getResults(gg.getResultsCount())
clearResults()
restoreResults(Results)
if #all == 0 then setRanges(memory) gg.alert('未找到结果')  return end
gg.searchNumber(toHex(all[1].address - 16) .. 'h~' .. toHex(all[1].address) .. 'h', 32)
local all = gg.getResults(gg.getResultsCount())
clearResults()
setRanges(memory)
local Tab = {}
for i, v in ipairs(all) do
local value = BaAdd(v.address - 24)
if value and value ~= 0 then table.insert(Tab, {address = value, flags = 4, name = sr[1]}) end
end
gg.addListItems(Tab)
end

function inverse()
local sr = gg.getSelectedListItems()
if not sr[1] then gg.alert('未勾选项目') return end
local range = gg.prompt({'反查范围(函数头0即可)[0;80]'}, {'0'}, {'number'})
if not range then return end
local Results = clearResults()
local memory = setRanges(gg.REGION_C_ALLOC)
local result,range = {},range[1]
for i = 1,#sr do
local add = sr[i].address
gg.searchNumber((add - range)..'~'..add,32)
local all = gg.getResults(gg.getResultsCount())
clearResults()
if #all == 0 then gg.alert('第'..i..'条未找到结果')
else
for _, v in ipairs(all) do
local method = BaAdd(v.address + 24)
if method and method ~= 0 and IfField(method) then
local type = BaVal(v.address -8, 4)
local offset_ = BaAdd(v.address + 144)
local type_Tab = {
['UInt64'] = 65535,
['void'] = 131071,
['private'] = 262143
}
for name, value in pairs(type_Tab) do
if type == value then type = name break end
end
table.insert(result, {
['class'] = readUtf8String(BaAdd(BaAdd(v.address + 32) + 16)),
['method'] = readUtf8String(method),
['type'] = type,
['offset'] = add - v.value,
['serial'] = i
})
end end end end
setRanges(memory)
if #result < 1 then return end
table.sort(result, function(a, b) return compareTables(a, b) end)
local alert,alert_name = {},{}
for i, v in pairs(result) do table.insert(alert, '类名：'..v.class..'\n方法名：'..v.method..'\n偏移：0x'..toHex(v.offset)..'('..v.offset..')\n类型：'..v.type..'\n保存列表：['..v.serial..']') if v.offset ==0 then table.insert(alert_name, true) else table.insert(alert_name, false) end end
local mumi_inverse = gg.multiChoice(alert,alert_name,'查到'..#result..'个结果')
if mumi_inverse then
for i, v in pairs(mumi_inverse) do
if v == true then sr[result[i].serial].name = alert[i] end
end
gg.addListItems(sr)
end
end

function main()
zt = 2
local choice = disasm()
if not choice or #choice[2] < 1 then gg.alert('未找到操作码') zt = 1 return end
local mare = gg.choice(choice[2], nil, '共载入'..#choice[2]..'个操作码')
if not mare then Tools(choice[2],2) else 
local edit = gg.prompt({choice[1][mare],'用NOP填充','B原地断点','RET提前返回'},{choice[2][mare],false,false,false},{choice[3][mare],'checkbox','checkbox','checkbox'})
if edit then
if tonumber(edit[1]) == 0 or edit[1] == '' then edit[1] = 'NOP' end
local precut = {nil,'NOP','B [PC,#0x0]','RET'}
for i,v in pairs(precut) do
if edit[i]==true then edit[1] = v end
end
Set(choice[1][mare],4,'~A8 '..edit[1])
end
end
end

function main_2()
zt = 3
local choice = disasm()
if not choice or #choice[2] < 1 then gg.alert('未找到操作码') zt = 1 return end
insert(choice)
local mare = gg.prompt(choice[1],choice[2],choice[3])
if not mare then Tools(choice[2],1) else 
if mare then
local set = {}
local creat_ = mare[1]
remove(choice) table.remove(mare,1)
for i, v in pairs(mare) do
if tonumber(v) == 0 or v == '' then mare[i] = 'NOP' end
end
for i, v in pairs(mare) do
if v ~= choice[2][i] then table.insert(set, {address = tonumber(choice[1][i]), value = '~A8 '..v, flags = 4}) end 
end
if #set > 0 then
if creat_ == true then give_creat(set) end
gg.setValues(set) 
else
gg.alert('你啥都没改啊\n哥们儿？')
end
end
end
end

function home()
zt = 1
local mumi_set = {Method_Name_Search,inverse,pegging,load_lib,call,switch,function() give_creat(gg.getSelectedListItems()) end,set_creat,function() os.exit() end}
    local mumi = gg.multiChoice({'搜索方法名','反查函数','反查字段','加载模块偏移','获取寄存器值','修改操作码','生成文件','载入文件','退出脚本'},nil,'模块：libil2cpp.so\n端口：'..Port..'\nPowered by 9527')
if mumi then
for i, v in pairs(mumi) do
if v == true then mumi_set[i]() end
end
end
end



libil2cpp, Port= lib2cpp_port()
metadata = gg.getRangesList("global-metadata")[1]
gg.showUiButton() zt = 1
while true do
if gg.isClickedUiButton() then
local list_ui = {home,main,main_2}
list_ui[zt]()
end
end